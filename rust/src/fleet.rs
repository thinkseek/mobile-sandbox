#![allow(dead_code, unused_variables)]

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use base64::Engine as _;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::cairn_verified::{
    mobile_sandbox_classify_slot_usage, mobile_sandbox_decide_status_cache,
    MobileSandboxSlotUsageClass, MobileSandboxStatusCacheDecision,
};
use crate::driver_android::{
    adb_exec, parse_resumed_activity, probe_android_host, scan_crashes_and_anrs, validate_remote_path,
    wait_child_output_timeout, EmulatorGrpcClient, PersistentAdbShell,
};
use crate::driver_desktop::{
    probe_desktop_host, ssh_exec, DesktopAgentClient, DesktopCheckpointManager, PersistentQmpClient,
    PersistentVncClient,
};
use crate::driver_x86sim::X86SimDriver;
use crate::http_client::HttpPool;
use crate::pixel::{
    compute_frame_hash, compute_ui_diff, decode_png_rgb, find_element_by_target,
    ppm_to_png, probe_image_dims, rank_target_candidates, render_cross_platform_som,
    resolve_norm1000_coords,
};
use crate::proc_monitor::{
    check_lease_access as pm_check_lease_access, claim_slot as pm_claim_slot,
    collect_ignored_socket_inodes, count_loopback_established, load_leases as pm_load_leases,
    overlay_leases, query_systemd_units, read_qemu_pid, release_slot as pm_release_slot, ProcCpuTracker,
    ProcSnapshot,
};
use crate::types::{
    now_iso, now_ms, platform_capabilities_json, read_agent_token, resolve_jailed_host_path, ApiError,
    FleetConfig, FleetStatusReport, FrameResult, SlotStatus, UiElement, Viewport, VM_PLATFORMS,
};
use crate::verifier_rl::{
    count_log_crashes, evaluate_verification, RlEnvStore, SlotBaseline, VerifySignals,
};

const STATUS_CACHE_TTL_MS: u64 = 2500;
const STATUS_MAX_STALE_MS: u64 = 30_000;
const STATUS_ACTIVE_WINDOW_MS: u64 = 15_000;
const BACKGROUND_REFRESH_SECS: u64 = 4;
const FRAME_CACHE_MS: u64 = 500;
const BUSY_CPU_THRESHOLD_PCT: f64 = 120.0;
const MAX_FILE_TRANSFER_BYTES: usize = 8 * 1024 * 1024;

const SLOT_ID_RE_STR: &str = r"^[a-z0-9][a-z0-9_-]{1,40}$";
const READ_ONLY_ACTIONS: &[&str] = &[
    "capabilities",
    "baseline",
    "snapshot",
    "foreground",
    "logs",
    "processes",
    "apps",
    "network",
    "verify",
    "file_pull",
];
const INTERACTIVE_WRITE_ACTIONS: &[&str] = &[
    "tap",
    "click",
    "double_click",
    "right_click",
    "swipe",
    "scroll",
    "drag",
    "type",
    "key",
    "hotkey",
    "button",
    "launch",
];

#[derive(Debug, Clone)]
pub struct AndroidSlotSpec {
    pub id: String,
    pub slot: String,
    pub avd: String,
    pub adb_port: u16,
    pub grpc_port: u16,
    pub serial: String,
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, Clone)]
enum SlotTarget {
    Android {
        slot: String,
        serial: String,
        grpc_port: u16,
    },
    Ios {
        slot: String,
        phone: String,
    },
    MacOs {
        slot: String,
        phone: String,
        agent_port: u16,
        host_ssh_port: u16,
    },
    Windows {
        slot: String,
        vmid: u16,
        ssh_port: u16,
        vnc_port: u16,
        ssh_user: String,
        qmp_sock: PathBuf,
    },
    Linux {
        slot: String,
        vmid: u16,
        ssh_port: u16,
        vnc_port: u16,
        ssh_user: String,
        is_host_vm: bool,
        role: String,
        qmp_sock: PathBuf,
    },
    Remote {
        slot: String,
        host: String,
        endpoint: String,
    },
}

impl SlotTarget {
    fn platform(&self) -> &'static str {
        match self {
            SlotTarget::Android { .. } => "android",
            SlotTarget::Ios { .. } => "ios",
            SlotTarget::MacOs { .. } => "macos",
            SlotTarget::Windows { .. } => "windows",
            SlotTarget::Linux { .. } => "linux",
            SlotTarget::Remote { .. } => "linux",
        }
    }

    fn is_host_vm(&self) -> bool {
        matches!(self, SlotTarget::Linux { is_host_vm: true, .. })
    }

    fn role(&self) -> String {
        match self {
            SlotTarget::Linux { role, .. } => role.clone(),
            _ => String::new(),
        }
    }
}

fn remote_slot_err(slot: &str, host: &str, endpoint: &str) -> ApiError {
    ApiError::not_implemented(
        "remote_slot_not_directly_controlled",
        format!("slot {slot} is managed remotely on {host} ({endpoint}); direct local gateway actions are unsupported"),
    )
    .with_extra(json!({ "host": host, "endpoint": endpoint }))
}

fn resolve_slot_target(config: &FleetConfig, slot: &str) -> Result<SlotTarget, ApiError> {
    let s = slot.trim();
    static SLOT_RE: OnceLock<regex::Regex> = OnceLock::new();
    let re = SLOT_RE.get_or_init(|| regex::Regex::new(SLOT_ID_RE_STR).expect("valid slot regex"));
    if !re.is_match(s) {
        return Err(ApiError::bad_request("invalid_slot", format!("invalid slot: {slot}")));
    }
    if s.starts_with("ios-") {
        return Ok(SlotTarget::Ios { slot: s.to_string(), phone: s.to_string() });
    }
    if let Some(rest) = s.strip_prefix("macos-") {
        if let Ok(n) = rest.parse::<u16>() {
            return Ok(SlotTarget::MacOs {
                slot: s.to_string(),
                phone: s.to_string(),
                agent_port: 17780u16.saturating_add(n),
                host_ssh_port: config.macos_host.ssh_port,
            });
        }
        return Ok(SlotTarget::MacOs {
            slot: s.to_string(),
            phone: s.to_string(),
            agent_port: 0,
            host_ssh_port: config.macos_host.ssh_port,
        });
    }
    if let Some(rest) = s.strip_prefix("win11-") {
        if let Ok(id) = rest.parse::<u16>() {
            let ssh_user = if config.win_ssh_user.trim().is_empty() {
                "Administrator".to_string()
            } else {
                config.win_ssh_user.clone()
            };
            return Ok(SlotTarget::Windows {
                slot: s.to_string(),
                vmid: id,
                ssh_port: 22200u16.saturating_add(id),
                vnc_port: 5900u16.saturating_add(id),
                ssh_user,
                qmp_sock: Path::new(&config.vm_tools_dir)
                    .join("instances")
                    .join(format!("vm-{id}"))
                    .join("qmp.sock"),
            });
        }
    }
    if let Some(rest) = s.strip_prefix("linux-") {
        if let Ok(id) = rest.parse::<u16>() {
            let lv = config.linux_vms.iter().find(|x| x.vmid == id);
            let role = lv.map(|x| x.role.clone()).unwrap_or_default();
            let ssh_user = if config.ssh_user.trim().is_empty() {
                "tiger".to_string()
            } else {
                config.ssh_user.clone()
            };
            return Ok(SlotTarget::Linux {
                slot: s.to_string(),
                vmid: id,
                ssh_port: 22200u16.saturating_add(id),
                vnc_port: 5900u16.saturating_add(id),
                ssh_user,
                is_host_vm: !role.is_empty(),
                role,
                qmp_sock: Path::new(&config.vm_tools_dir)
                    .join("instances")
                    .join(format!("vm-{id}"))
                    .join("qmp.sock"),
            });
        }
    }
    if let Some(arm) = config.arm64_remote.iter().find(|r| r.slot == s) {
        return Ok(SlotTarget::Remote {
            slot: s.to_string(),
            host: arm.host.clone(),
            endpoint: arm.endpoint.clone(),
        });
    }
    if let Some(rest) = s.strip_prefix("android-a") {
        if let Ok(idx) = rest.parse::<u16>() {
            let adb_port = 5568u16.saturating_add(idx.saturating_mul(2));
            let grpc_port = 8568u16.saturating_add(idx.saturating_mul(2));
            return Ok(SlotTarget::Android {
                slot: s.to_string(),
                serial: format!("emulator-{adb_port}"),
                grpc_port,
            });
        }
    }
    if let Some(p) = config.android_prod.iter().find(|p| p.slot == s) {
        return Ok(SlotTarget::Android {
            slot: s.to_string(),
            serial: format!("emulator-{}", p.adb_port),
            grpc_port: p.grpc_port,
        });
    }
    Err(ApiError::not_found("unknown_slot", format!("unknown slot: {slot}")))
}

fn remote_err_for_target(t: &SlotTarget) -> Option<ApiError> {
    match t {
        SlotTarget::Remote { slot, host, endpoint } => Some(remote_slot_err(slot, host, endpoint)),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Generic helpers
// ---------------------------------------------------------------------------

fn as_f64_value(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse::<f64>().ok(),
        _ => None,
    }
    .filter(|f| f.is_finite())
}

fn value_to_i32(v: Option<&Value>) -> i32 {
    v.and_then(as_f64_value).map(|f| f.round() as i32).unwrap_or(0)
}

fn numeric_field_i32(obj: &Value, key: &str) -> i32 {
    obj.get(key)
        .and_then(as_f64_value)
        .map(|f| f.trunc().clamp(0.0, i32::MAX as f64) as i32)
        .unwrap_or(0)
}

fn payload_f64(p: &Value, key: &str) -> Option<f64> {
    p.get(key).and_then(as_f64_value)
}

fn payload_u64(p: &Value, key: &str) -> Option<u64> {
    payload_f64(p, key).map(|f| f.max(0.0) as u64)
}

fn payload_str<'a>(p: &'a Value, key: &str) -> &'a str {
    p.get(key).and_then(Value::as_str).unwrap_or("")
}

fn bool_flag(v: Option<&Value>) -> bool {
    match v {
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_i64() != Some(0),
        Some(Value::String(s)) => matches!(s.trim(), "1" | "true" | "yes" | "on"),
        _ => false,
    }
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn b64_encode(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn b64_decode(raw: &str) -> Option<Vec<u8>> {
    let clean: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.is_empty() {
        return Some(Vec::new());
    }
    base64::engine::general_purpose::STANDARD
        .decode(&clean)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(&clean))
        .ok()
}

fn mcp_text(res: &Value) -> String {
    res.get("content")
        .and_then(Value::as_array)
        .and_then(|arr| arr.iter().find(|c| c.get("type").and_then(Value::as_str) == Some("text")))
        .and_then(|c| c.get("text"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

fn mcp_is_error(res: &Value) -> bool {
    res.get("isError").and_then(Value::as_bool).unwrap_or(false)
}

fn try_json(s: &str) -> Option<Value> {
    serde_json::from_str(s.trim()).ok()
}

fn set_transport(v: &mut Value, transport: &str) {
    if let Some(obj) = v.as_object_mut() {
        obj.insert("transport".to_string(), json!(transport));
    }
}

fn annotate_agent_response(v: &mut Value, transport: &str, status: u16) {
    if let Some(obj) = v.as_object_mut() {
        obj.insert("transport".to_string(), json!(transport));
        if status >= 400 && !obj.contains_key("status") {
            obj.insert("status".to_string(), json!(status));
        }
    }
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn parse_sqlite_stdout(stdout: &str) -> (Value, i64) {
    let trimmed = stdout.trim();
    match try_json(trimmed) {
        Some(Value::Object(obj)) => {
            let rows = obj
                .get("rows")
                .and_then(Value::as_array)
                .cloned()
                .map(Value::Array)
                .unwrap_or_else(|| json!([]));
            let count = obj
                .get("count")
                .and_then(as_f64_value)
                .map(|f| f.trunc() as i64)
                .unwrap_or_else(|| rows.as_array().map(|a| a.len() as i64).unwrap_or(0));
            (rows, count)
        }
        Some(Value::Array(arr)) => {
            let n = arr.len() as i64;
            (Value::Array(arr), n)
        }
        _ => {
            let lines: Vec<Value> = trimmed
                .lines()
                .filter(|l| !l.trim().is_empty())
                .map(|l| json!(l))
                .collect();
            let n = lines.len() as i64;
            (Value::Array(lines), n)
        }
    }
}

fn fin_num(f: f64) -> Value {
    if f.is_finite() {
        json!(f)
    } else {
        Value::Null
    }
}

fn find_ffmpeg() -> Option<String> {
    for var in ["MOBILE_SANDBOX_FFMPEG_BIN", "PA_FFMPEG_BIN"] {
        if let Ok(v) = std::env::var(var) {
            let t = v.trim();
            if !t.is_empty() && Path::new(t).exists() {
                return Some(t.to_string());
            }
        }
    }
    for c in ["/opt/tiger/ss_bin/ffmpeg", "/usr/bin/ffmpeg", "/usr/local/bin/ffmpeg"] {
        if Path::new(c).exists() {
            return Some(c.to_string());
        }
    }
    None
}

fn is_valid_checkpoint_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 48
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn android_button_map() -> &'static HashMap<&'static str, &'static str> {
    static MAP: OnceLock<HashMap<&'static str, &'static str>> = OnceLock::new();
    MAP.get_or_init(|| {
        let mut m = HashMap::new();
        m.insert("home", "GoHome");
        m.insert("back", "GoBack");
        m.insert("recents", "AppSwitch");
        m.insert("overview", "AppSwitch");
        m.insert("power", "Power");
        m.insert("lock", "Power");
        m.insert("volup", "AudioVolumeUp");
        m.insert("voldown", "AudioVolumeDown");
        m.insert("enter", "Enter");
        m.insert("menu", "Menu");
        m
    })
}

fn x86_key_alias(low: &str) -> Option<&'static str> {
    match low {
        "command" | "meta" | "super" | "win" => Some("cmd"),
        "control" => Some("ctrl"),
        "option" | "opt" => Some("alt"),
        "esc" => Some("escape"),
        "enter" | "ret" => Some("return"),
        "bksp" | "backspace" => Some("delete"),
        "spc" => Some("space"),
        "del" => Some("forwarddelete"),
        _ => None,
    }
}

fn map_x86sim_key(raw: &str) -> String {
    let s = raw;
    if s.chars().count() == 1 && s != " " && s != "\n" && s != "\t" {
        return s.to_string();
    }
    let low = s.trim().to_lowercase();
    if low.contains('+') {
        return low
            .split('+')
            .map(|p| {
                let t = p.trim();
                x86_key_alias(t).unwrap_or(t).to_string()
            })
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("+");
    }
    x86_key_alias(&low).unwrap_or(&low).to_string()
}

fn is_safe_x86_key(k: &str) -> bool {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        regex::Regex::new(
            r#"^(?:(?:cmd|ctrl|alt|shift)\+){0,3}(?:[A-Za-z0-9._:@/-]{1,32}|[!@#$%^&*()_+=\[\]{}\\|;:'",.<>?`~-])$"#,
        )
        .expect("valid key regex")
    });
    !k.is_empty() && re.is_match(k)
}

fn is_safe_pkg_name(pkg: &str) -> bool {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    let re = RE.get_or_init(|| regex::Regex::new(r"^[a-zA-Z0-9._]{1,128}$").expect("pkg regex"));
    re.is_match(pkg)
}

// ---------------------------------------------------------------------------
// Viewport / snapshot / foreground normalization (vm_contract.mjs parity)
// ---------------------------------------------------------------------------

fn default_viewport_for(platform: &str) -> Viewport {
    match platform {
        "android" => Viewport { width: 540, height: 960, unit: "px".into(), scale: 1.0 },
        "ios" => Viewport { width: 402, height: 874, unit: "pt".into(), scale: 2.0 },
        "macos" => Viewport { width: 1280, height: 800, unit: "pt".into(), scale: 2.0 },
        _ => Viewport { width: 1920, height: 1080, unit: "px".into(), scale: 1.0 },
    }
}

fn resolve_slot_viewport(
    platform: &str,
    last: Option<&Viewport>,
    pixel_width: u32,
    pixel_height: u32,
) -> Viewport {
    let def = default_viewport_for(platform);
    let unit = last
        .map(|v| v.unit.clone())
        .filter(|u| !u.is_empty())
        .unwrap_or_else(|| def.unit.clone());
    let logical_w = match last {
        Some(v) if v.width > 0 => v.width,
        _ => {
            if unit == "px" && pixel_width > 0 {
                pixel_width
            } else {
                def.width
            }
        }
    };
    let logical_h = match last {
        Some(v) if v.height > 0 => v.height,
        _ => {
            if unit == "px" && pixel_height > 0 {
                pixel_height
            } else {
                def.height
            }
        }
    };
    let mut scale = if pixel_width > 0 && logical_w > 0 {
        ((pixel_width as f64 / logical_w as f64) * 100.0).round() / 100.0
    } else {
        def.scale
    };
    if scale <= 0.0 {
        scale = def.scale;
    }
    Viewport { width: logical_w, height: logical_h, unit, scale }
}

fn resolve_norm1000_payload(payload: &Value, vp: &Viewport) -> Value {
    let coord_space = payload
        .get("coord_space")
        .or_else(|| payload.get("coordSpace"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_lowercase();
    if coord_space != "norm1000" {
        return payload.clone();
    }
    let mut out = payload.as_object().cloned().unwrap_or_default();
    for (key, is_y) in [
        ("x", false),
        ("y", true),
        ("x1", false),
        ("y1", true),
        ("x2", false),
        ("y2", true),
    ] {
        if let Some(val) = out.get(key).cloned() {
            if let Some(n) = as_f64_value(&val) {
                let (nx, ny) = resolve_norm1000_coords(n, n, "norm1000", vp);
                let v = if is_y { ny } else { nx };
                out.insert(key.to_string(), json!(v));
            }
        }
    }
    out.insert("width".into(), json!(vp.width));
    out.insert("height".into(), json!(vp.height));
    out.insert("_norm1000_applied".into(), json!(true));
    Value::Object(out)
}

fn first_str_field(obj: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Some(s) = obj.get(*k).and_then(Value::as_str) {
            if !s.trim().is_empty() {
                return Some(s.to_string());
            }
        }
    }
    None
}

fn normalize_snapshot_elements(elements: &Value, platform: &str) -> (Vec<Value>, Vec<UiElement>) {
    let mut vals: Vec<Value> = Vec::new();
    let mut ui: Vec<UiElement> = Vec::new();
    let Some(arr) = elements.as_array() else {
        return (vals, ui);
    };
    for (idx, el) in arr.iter().enumerate() {
        let Some(obj) = el.as_object() else { continue };
        let ref_id = obj
            .get("ref")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .or_else(|| match obj.get("id") {
                Some(Value::String(s)) if !s.is_empty() => Some(format!("@e{s}")),
                Some(Value::Number(n)) => Some(format!("@e{n}")),
                _ => None,
            })
            .unwrap_or_else(|| format!("@e{}", idx + 1));
        let role = first_str_field(obj, &["role", "type", "class"]).unwrap_or_else(|| "element".into());
        let name = first_str_field(obj, &["name", "text", "desc", "title", "value", "automation_id", "id"])
            .unwrap_or_default()
            .trim()
            .to_string();
        let mut bounds: Option<[i32; 4]> = None;
        if let Some(b) = obj.get("bounds").and_then(Value::as_array).filter(|a| a.len() == 4) {
            bounds = Some([
                value_to_i32(b.get(0)),
                value_to_i32(b.get(1)),
                value_to_i32(b.get(2)),
                value_to_i32(b.get(3)),
            ]);
        } else if obj.get("x").is_some()
            && obj.get("y").is_some()
            && obj.get("w").is_some()
            && obj.get("h").is_some()
        {
            let x1 = value_to_i32(obj.get("x"));
            let y1 = value_to_i32(obj.get("y"));
            let w = value_to_i32(obj.get("w"));
            let h = value_to_i32(obj.get("h"));
            bounds = Some([x1, y1, x1 + w, y1 + h]);
        }
        if let Some(b) = bounds {
            if b[2] <= 0 || b[3] <= 0 || b[2] <= b[0] || b[3] <= b[1] {
                continue;
            }
        }
        let mut cx = obj.get("cx").and_then(as_f64_value).map(|v| v.round() as i32);
        let mut cy = obj.get("cy").and_then(as_f64_value).map(|v| v.round() as i32);
        if (cx.is_none() || cy.is_none()) && bounds.is_some() {
            let b = bounds.unwrap();
            if cx.is_none() {
                cx = Some(((b[0] as f64 + b[2] as f64) / 2.0).round() as i32);
            }
            if cy.is_none() {
                cy = Some(((b[1] as f64 + b[3] as f64) / 2.0).round() as i32);
            }
        }
        if (cx.is_none() || cy.is_none()) && bounds.is_none() {
            if let (Some(x), Some(y)) = (obj.get("x").and_then(as_f64_value), obj.get("y").and_then(as_f64_value)) {
                if cx.is_none() {
                    cx = Some(x.round() as i32);
                }
                if cy.is_none() {
                    cy = Some(y.round() as i32);
                }
            }
        }
        let cx = cx.unwrap_or(0);
        let cy = cy.unwrap_or(0);
        if bounds.is_none() {
            bounds = Some([(cx - 18).max(0), (cy - 12).max(0), cx + 18, cy + 12]);
        }
        let mut norm = obj.clone();
        norm.insert("ref".into(), json!(ref_id));
        norm.insert("role".into(), json!(role));
        norm.insert("name".into(), json!(name));
        norm.insert("bounds".into(), json!(bounds));
        norm.insert("cx".into(), json!(cx));
        norm.insert("cy".into(), json!(cy));
        if !platform.is_empty() {
            norm.insert("platform".into(), json!(platform));
        }
        let states = obj
            .get("states")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
            .unwrap_or_default();
        let value_opt = obj.get("value").and_then(Value::as_str).map(String::from);
        let id_opt = obj.get("id").and_then(|v| match v {
            Value::String(s) => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        });
        ui.push(UiElement {
            ref_id: ref_id.clone(),
            role: role.clone(),
            name: name.clone(),
            cx,
            cy,
            bounds,
            value: value_opt,
            id: id_opt,
            states,
            platform: platform.to_string(),
        });
        vals.push(Value::Object(norm));
    }
    (vals, ui)
}

fn normalize_foreground_value(res: &mut Value, platform: &str, vp: Viewport) {
    let Some(obj) = res.as_object_mut() else { return };
    let pick = |obj: &Map<String, Value>, keys: &[&str]| -> String {
        for k in keys {
            if let Some(s) = obj.get(*k).and_then(Value::as_str) {
                let t = s.trim();
                if !t.is_empty() {
                    return t.to_string();
                }
            }
        }
        String::new()
    };
    let mut app = pick(obj, &["app", "process", "bundle_id", "package", "wm_class"]);
    let mut title = {
        let t = pick(obj, &["title", "activity"]);
        if !t.is_empty() {
            t
        } else if !app.is_empty() {
            app.clone()
        } else {
            pick(obj, &["header"])
        }
    };
    let bundle_id = pick(obj, &["bundle_id", "package"]);
    let plat = obj
        .get("platform")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(|| platform.to_string());
    if plat == "windows"
        && app.is_empty()
        && obj.get("ok").and_then(Value::as_bool) != Some(false)
        && obj.get("hwnd").and_then(Value::as_i64) == Some(0)
    {
        app = "explorer".into();
        if title.is_empty() {
            title = "Desktop".into();
        }
    }
    obj.insert("platform".into(), json!(plat));
    if !app.is_empty() {
        obj.insert("app".into(), json!(app));
    }
    if !title.is_empty() {
        obj.insert("title".into(), json!(title));
    }
    if !bundle_id.is_empty() {
        obj.insert("bundle_id".into(), json!(bundle_id));
    }
    obj.insert("viewport".into(), serde_json::to_value(vp).unwrap_or(json!({})));
}

fn value_matches_filter(v: &Value, needle_lower: &str) -> bool {
    match v {
        Value::String(s) => s.to_lowercase().contains(needle_lower),
        other => other.to_string().to_lowercase().contains(needle_lower),
    }
}

fn payload_limit_usize(payload: &Value, max: usize) -> Option<usize> {
    let raw = payload_f64(payload, "lines").or_else(|| payload_f64(payload, "limit"))?;
    if !raw.is_finite() || raw <= 0.0 {
        return None;
    }
    Some((raw.trunc() as usize).clamp(1, max))
}

fn is_system_app_entry(platform: &str, v: &Value) -> Option<bool> {
    let obj = v.as_object()?;
    match platform {
        "ios" => {
            let kind = obj.get("kind").and_then(Value::as_str).unwrap_or("");
            let bid = obj.get("bundle_id").and_then(Value::as_str).unwrap_or("");
            Some(kind.eq_ignore_ascii_case("system") || bid.starts_with("com.apple."))
        }
        "macos" => {
            let path = obj.get("path").and_then(Value::as_str).unwrap_or("");
            let bid = obj.get("bundle_id").and_then(Value::as_str).unwrap_or("");
            Some(path.starts_with("/System/") || bid.starts_with("com.apple."))
        }
        "windows" => {
            let src = obj.get("source").and_then(Value::as_str).unwrap_or("");
            let path = obj.get("path").and_then(Value::as_str).unwrap_or("").to_lowercase();
            Some(src.eq_ignore_ascii_case("system") || path.contains("\\windows\\"))
        }
        _ => None,
    }
}

fn normalize_apps_value(res: &mut Value, platform: &str) {
    normalize_apps_value_opts(res, platform, "", "", None);
}

fn normalize_apps_value_opts(
    res: &mut Value,
    platform: &str,
    scope: &str,
    filter: &str,
    limit: Option<usize>,
) {
    let Some(obj) = res.as_object_mut() else { return };
    let plat = ensure_platform(obj, platform);
    let mut apps: Vec<Value> = if let Some(arr) = obj.get("apps").and_then(Value::as_array) {
        arr.clone()
    } else if let Some(pkgs) = obj.get("packages").and_then(Value::as_array) {
        pkgs.iter()
            .filter_map(Value::as_str)
            .map(|p| json!({ "name": p, "package": p }))
            .collect()
    } else if let Some(gui) = obj.get("gui").and_then(Value::as_array).filter(|a| !a.is_empty()) {
        gui.clone()
    } else if let Some(top) = obj.get("top").and_then(Value::as_array) {
        top.clone()
    } else {
        Vec::new()
    };
    let clean_scope = scope.trim().to_ascii_lowercase();
    if matches!(clean_scope.as_str(), "third-party" | "system") && plat != "android" {
        let want_sys = clean_scope == "system";
        if apps.iter().any(|item| is_system_app_entry(&plat, item).is_some()) {
            apps.retain(|item| is_system_app_entry(&plat, item) == Some(want_sys));
            obj.insert("scope".into(), json!(clean_scope));
        }
    }
    let clean_filter = filter.trim();
    if !clean_filter.is_empty() {
        let needle = clean_filter.to_lowercase();
        apps.retain(|item| value_matches_filter(item, &needle));
        obj.insert("filter".into(), json!(clean_filter));
    }
    if let Some(lim) = limit {
        if apps.len() > lim {
            obj.insert("total".into(), json!(apps.len()));
            apps.truncate(lim);
        }
    }
    let count = apps.len();
    obj.insert("apps".into(), Value::Array(apps));
    obj.insert("count".into(), json!(count));
}

fn ensure_platform(obj: &mut Map<String, Value>, platform: &str) -> String {
    if let Some(existing) = obj.get("platform").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        return existing.to_string();
    }
    obj.insert("platform".into(), json!(platform));
    platform.to_string()
}

fn normalize_processes_value(res: &mut Value, platform: &str) {
    normalize_processes_value_opts(res, platform, "", None);
}

fn normalize_processes_value_opts(res: &mut Value, platform: &str, filter: &str, limit: Option<usize>) {
    let Some(obj) = res.as_object_mut() else { return };
    ensure_platform(obj, platform);
    let mut procs: Vec<Value> = if let Some(arr) = obj.get("processes").and_then(Value::as_array) {
        arr.clone()
    } else {
        let mut merged: Vec<Value> = Vec::new();
        let mut seen_pids: std::collections::HashSet<i64> = std::collections::HashSet::new();
        let mut seen_keys: std::collections::HashSet<String> = std::collections::HashSet::new();
        for key in ["gui", "top", "windows"] {
            let Some(arr) = obj.get(key).and_then(Value::as_array) else { continue };
            for item in arr {
                if let Some(m) = item.as_object() {
                    if let Some(pid) = m.get("pid").and_then(Value::as_i64).filter(|p| *p > 0) {
                        if !seen_pids.insert(pid) {
                            continue;
                        }
                    } else {
                        let k = format!(
                            "{}|{}|{}",
                            m.get("name").and_then(Value::as_str).unwrap_or(""),
                            m.get("title").and_then(Value::as_str).unwrap_or(""),
                            m.get("wm_class").and_then(Value::as_str).unwrap_or("")
                        );
                        if k != "||" && !seen_keys.insert(k) {
                            continue;
                        }
                    }
                }
                merged.push(item.clone());
            }
        }
        merged
    };
    let clean_filter = filter.trim();
    if !clean_filter.is_empty() {
        let needle = clean_filter.to_lowercase();
        procs.retain(|item| value_matches_filter(item, &needle));
        obj.insert("filter".into(), json!(clean_filter));
    }
    if let Some(lim) = limit {
        if procs.len() > lim {
            obj.insert("total".into(), json!(procs.len()));
            procs.truncate(lim);
        }
    }
    let count = procs.len();
    obj.insert("processes".into(), Value::Array(procs));
    obj.insert("count".into(), json!(count));
}

fn normalize_logs_value(res: &mut Value, platform: &str) {
    normalize_logs_value_opts(res, platform, "", None);
}

fn normalize_logs_value_opts(res: &mut Value, platform: &str, filter: &str, limit: Option<usize>) {
    let clean_filter = filter.trim();
    let plat = {
        let Some(obj) = res.as_object_mut() else { return };
        let plat = ensure_platform(obj, platform);
        let mut entries: Vec<Value> = if let Some(arr) = obj.get("entries").and_then(Value::as_array) {
            arr.clone()
        } else {
            let raw = obj
                .get("logs")
                .and_then(Value::as_str)
                .or_else(|| obj.get("output").and_then(Value::as_str))
                .unwrap_or("");
            raw.lines()
                .filter(|l| !l.trim().is_empty())
                .map(|l| Value::String(l.to_string()))
                .collect()
        };
        if !clean_filter.is_empty() {
            let needle = clean_filter.to_lowercase();
            entries.retain(|item| value_matches_filter(item, &needle));
            obj.insert("filter".into(), json!(clean_filter));
        }
        if let Some(lim) = limit {
            if entries.len() > lim {
                let drop_n = entries.len() - lim;
                entries.drain(..drop_n);
            }
        }
        let count = entries.len();
        obj.insert("entries".into(), Value::Array(entries));
        obj.insert("count".into(), json!(count));
        plat
    };
    if !clean_filter.is_empty() {
        let filtered_probe = json!({
            "ok": res.get("ok").and_then(Value::as_bool).unwrap_or(true),
            "entries": res.get("entries").cloned().unwrap_or_else(|| json!([])),
        });
        let crashes = count_log_crashes(&plat, &filtered_probe);
        if let Some(obj) = res.as_object_mut() {
            obj.insert("crashes".into(), json!(crashes));
        }
    } else {
        let need_crashes = res
            .as_object()
            .map(|o| !o.get("crashes").map(Value::is_number).unwrap_or(false))
            .unwrap_or(false);
        if need_crashes {
            let crashes = count_log_crashes(&plat, res);
            if let Some(obj) = res.as_object_mut() {
                obj.insert("crashes".into(), json!(crashes));
            }
        }
    }
}

fn normalize_network_value(res: &mut Value, platform: &str) {
    normalize_network_value_opts(res, platform, "", None);
}

fn normalize_network_value_opts(res: &mut Value, platform: &str, filter: &str, limit: Option<usize>) {
    let Some(obj) = res.as_object_mut() else { return };
    ensure_platform(obj, platform);
    let mut connections: Vec<Value> = if let Some(arr) = obj.get("connections").and_then(Value::as_array) {
        arr.clone()
    } else if let Some(raw) = obj.get("connections").and_then(Value::as_str) {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            Vec::new()
        } else if trimmed.starts_with('[') || trimmed.starts_with('{') {
            match serde_json::from_str::<Value>(trimmed) {
                Ok(Value::Array(arr)) => arr,
                Ok(v @ Value::Object(_)) => vec![v],
                _ => trimmed
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .map(|l| Value::String(l.to_string()))
                    .collect(),
            }
        } else {
            trimmed
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(|l| Value::String(l.to_string()))
                .collect()
        }
    } else if let Some(raw) = obj.get("output").and_then(Value::as_str) {
        let trimmed = raw.trim();
        let lower = trimmed.to_ascii_lowercase();
        if trimmed.is_empty() || lower.starts_with("no requests") {
            Vec::new()
        } else {
            trimmed
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(|l| Value::String(l.to_string()))
                .collect()
        }
    } else {
        Vec::new()
    };
    let clean_filter = filter.trim();
    if !clean_filter.is_empty() {
        let needle = clean_filter.to_lowercase();
        connections.retain(|item| value_matches_filter(item, &needle));
        obj.insert("filter".into(), json!(clean_filter));
    }
    if let Some(lim) = limit {
        if connections.len() > lim {
            obj.insert("total".into(), json!(connections.len()));
            connections.truncate(lim);
        }
    }
    let count = connections.len();
    obj.insert("connections".into(), Value::Array(connections));
    obj.insert("count".into(), json!(count));
}

fn normalize_clipboard_value(res: &mut Value, platform: &str) {
    let Some(obj) = res.as_object_mut() else { return };
    ensure_platform(obj, platform);
}

fn resolve_clipboard_op<'a>(subaction: &'a str, mode: &'a str, payload: &'a Value) -> &'a str {
    let op = payload_str(payload, "operation");
    if !subaction.is_empty() {
        subaction
    } else if !mode.is_empty() {
        mode
    } else if !op.is_empty() {
        op
    } else if payload.get("text").map(|v| !v.is_null()).unwrap_or(false) {
        "set"
    } else {
        "get"
    }
}

fn parse_x86_logs_entries(out: &str, max_lines: usize) -> Vec<String> {
    let parsed = try_json(out);
    let body = parsed
        .as_ref()
        .and_then(|p| p.get("log").or_else(|| p.get("answer")).and_then(Value::as_str))
        .unwrap_or(out);
    let mut entries: Vec<String> = body
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(String::from)
        .collect();
    if max_lines > 0 && entries.len() > max_lines {
        let start = entries.len() - max_lines;
        entries.drain(..start);
    }
    entries
}

fn is_logcat_banner_line(line: &str) -> bool {
    let trimmed = line.trim_start();
    trimmed.starts_with("-----") && trimmed.to_ascii_lowercase().contains("beginning of ")
}

fn parse_android_logcat_entries(log_out: &str, max_lines: usize) -> Vec<String> {
    let mut entries: Vec<String> = log_out
        .lines()
        .filter(|l| !l.trim().is_empty() && !is_logcat_banner_line(l))
        .map(String::from)
        .collect();
    if max_lines > 0 && entries.len() > max_lines {
        let start = entries.len() - max_lines;
        entries.drain(..start);
    }
    entries
}

fn resolve_log_bundle_id(platform: &str, payload: &Value, baseline: Option<&SlotBaseline>) -> String {
    for key in ["bundle_id", "bundleId", "package"] {
        let v = payload_str(payload, key).trim();
        if !v.is_empty() {
            return v.to_string();
        }
    }
    if platform == "ios" {
        if let Some(b) = baseline {
            let base_bundle = b
                .foreground
                .get("bundle_id")
                .or_else(|| b.foreground.get("app"))
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            if !base_bundle.is_empty() && !base_bundle.eq_ignore_ascii_case("com.apple.springboard") {
                return base_bundle.to_string();
            }
        }
    }
    String::new()
}

fn normalize_rl_step_payload(opts: &Value) -> Value {
    let Some(outer) = opts.as_object() else {
        return opts.clone();
    };
    if let Some(inner) = outer.get("action").and_then(Value::as_object) {
        let mut merged = outer.clone();
        merged.remove("action");
        for (k, v) in inner {
            merged.insert(k.clone(), v.clone());
        }
        if !merged.get("action").and_then(Value::as_str).map(|s| !s.trim().is_empty()).unwrap_or(false) {
            if let Some(ty) = inner.get("type").and_then(Value::as_str).filter(|s| !s.trim().is_empty()) {
                merged.insert("action".into(), json!(ty));
            }
        }
        return Value::Object(merged);
    }
    if !outer.get("action").and_then(Value::as_str).map(|s| !s.trim().is_empty()).unwrap_or(false) {
        if let Some(ty) = outer.get("type").and_then(Value::as_str).filter(|s| !s.trim().is_empty()) {
            let mut merged = outer.clone();
            merged.insert("action".into(), json!(ty));
            return Value::Object(merged);
        }
    }
    opts.clone()
}

fn slot_baseline_from_value(slot: &str, platform: &str, v: &Value) -> SlotBaseline {
    SlotBaseline {
        slot: v.get("slot").and_then(Value::as_str).filter(|s| !s.is_empty()).unwrap_or(slot).to_string(),
        platform: v
            .get("platform")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(platform)
            .to_string(),
        captured_at: v
            .get("captured_at")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .unwrap_or_else(now_iso),
        frame_hash: v.get("frame_hash").and_then(Value::as_str).unwrap_or("").to_string(),
        crash_count: numeric_field_i32(v, "crash_count"),
        anr_count: numeric_field_i32(v, "anr_count"),
        foreground: v.get("foreground").cloned().unwrap_or(Value::Null),
    }
}

// ---------------------------------------------------------------------------
// Manager state
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct CachedStatus {
    report: FleetStatusReport,
    at_ms: u64,
}

#[derive(Clone)]
struct CachedFrame {
    frame: FrameResult,
    at_ms: u64,
    epoch: u64,
}

#[derive(Clone)]
struct RlCfg {
    obs_mode: String,
    format: String,
    width: u32,
    height: u32,
    som: bool,
    max_steps: i32,
    max_stale_steps: i32,
    step_penalty: f64,
    terminal_reward: f64,
    verify: Option<Value>,
    max_elements: usize,
}

#[derive(Clone)]
struct RlRuntime {
    episode_id: String,
    slot: String,
    platform: String,
    cfg: RlCfg,
    step: i32,
    done: bool,
    stale_steps: i32,
    last_frame_hash: String,
    baseline: Option<SlotBaseline>,
    trajectory: Vec<Value>,
    max_trajectory_steps: usize,
}

struct RecorderSummary {
    out_path: PathBuf,
    frames: u64,
    fps: u32,
    started_ms: u64,
}

struct ActiveRecorder {
    out_path: PathBuf,
    fps: u32,
    started_ms: u64,
    frames: Arc<AtomicU64>,
    stop_tx: tokio::sync::watch::Sender<bool>,
    join: tokio::sync::Mutex<Option<tokio::task::JoinHandle<RecorderSummary>>>,
}

struct InFlightGuard<'a> {
    set: &'a Mutex<HashSet<String>>,
    slot: String,
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut s) = self.set.lock() {
            s.remove(&self.slot);
        }
    }
}

struct FleetInner {
    config: FleetConfig,
    http: HttpPool,
    ios_driver: Arc<X86SimDriver>,
    macos_driver: Arc<X86SimDriver>,
    agent: DesktopAgentClient,
    agent_token: String,
    checkpoint_mgr: DesktopCheckpointManager,
    cpu_tracker: ProcCpuTracker,
    rl_store: RlEnvStore,
    status_cache: Mutex<Option<CachedStatus>>,
    status_compute_lock: tokio::sync::Mutex<()>,
    status_refresh_inflight: AtomicBool,
    last_status_read_ms: AtomicU64,
    bg_started: AtomicBool,
    last_viewport: Mutex<HashMap<String, Viewport>>,
    last_snapshot_elements: Mutex<HashMap<String, Vec<UiElement>>>,
    slot_baselines: Mutex<HashMap<String, SlotBaseline>>,
    android_grpc_pool: Mutex<HashMap<String, Arc<EmulatorGrpcClient>>>,
    android_shell_pool: Mutex<HashMap<String, Arc<PersistentAdbShell>>>,
    qmp_pool: Mutex<HashMap<String, Arc<PersistentQmpClient>>>,
    vnc_pool: Mutex<HashMap<String, Arc<PersistentVncClient>>>,
    frame_cache: Mutex<HashMap<String, CachedFrame>>,
    frame_epochs: Mutex<HashMap<String, u64>>,
    active_recorders: Mutex<HashMap<String, Arc<ActiveRecorder>>>,
    rl_in_flight: Mutex<HashSet<String>>,
    rl_runtime: Mutex<HashMap<String, RlRuntime>>,
    rl_batches: AtomicU64,
}

impl FleetInner {
    fn new(config: FleetConfig) -> Self {
        let http = HttpPool::new();
        let ios_driver = Arc::new(X86SimDriver::new(
            config.ios_host.clone(),
            http.clone(),
            config.vm_tools_dir.clone(),
        ));
        let macos_driver = Arc::new(X86SimDriver::new(
            config.macos_host.clone(),
            http.clone(),
            config.vm_tools_dir.clone(),
        ));
        let agent_token = read_agent_token(Path::new(&config.vm_tools_dir));
        Self {
            config,
            http,
            ios_driver,
            macos_driver,
            agent: DesktopAgentClient::new(agent_token.clone()),
            agent_token,
            checkpoint_mgr: DesktopCheckpointManager::new(),
            cpu_tracker: ProcCpuTracker::new(),
            rl_store: RlEnvStore::new(),
            status_cache: Mutex::new(None),
            status_compute_lock: tokio::sync::Mutex::new(()),
            status_refresh_inflight: AtomicBool::new(false),
            last_status_read_ms: AtomicU64::new(0),
            bg_started: AtomicBool::new(false),
            last_viewport: Mutex::new(HashMap::new()),
            last_snapshot_elements: Mutex::new(HashMap::new()),
            slot_baselines: Mutex::new(HashMap::new()),
            android_grpc_pool: Mutex::new(HashMap::new()),
            android_shell_pool: Mutex::new(HashMap::new()),
            qmp_pool: Mutex::new(HashMap::new()),
            vnc_pool: Mutex::new(HashMap::new()),
            frame_cache: Mutex::new(HashMap::new()),
            frame_epochs: Mutex::new(HashMap::new()),
            active_recorders: Mutex::new(HashMap::new()),
            rl_in_flight: Mutex::new(HashSet::new()),
            rl_runtime: Mutex::new(HashMap::new()),
            rl_batches: AtomicU64::new(0),
        }
    }

    fn invalidate_frame_cache(&self, slot: &str) {
        {
            let mut epochs = self.frame_epochs.lock().unwrap_or_else(|e| e.into_inner());
            let e = epochs.entry(slot.to_string()).or_insert(0);
            *e = e.wrapping_add(1);
        }
        let prefix = format!("{slot}|");
        let mut cache = self.frame_cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.retain(|k, _| !k.starts_with(&prefix));
    }

    fn current_viewport_opt(&self, slot: &str) -> Option<Viewport> {
        self.last_viewport.lock().ok().and_then(|m| m.get(slot).cloned())
    }

    fn current_viewport(&self, slot: &str, platform: &str) -> Viewport {
        let last = self.current_viewport_opt(slot);
        resolve_slot_viewport(platform, last.as_ref(), 0, 0)
    }

    // ----- persistent pools -----

    fn get_android_grpc(&self, slot: &str, grpc_port: u16) -> Arc<EmulatorGrpcClient> {
        let mut pool = self.android_grpc_pool.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = pool.get(slot) {
            return c.clone();
        }
        let client = Arc::new(
            EmulatorGrpcClient::new(format!("http://127.0.0.1:{grpc_port}")).with_dimensions(540, 960),
        );
        pool.insert(slot.to_string(), client.clone());
        client
    }

    fn get_android_shell(&self, slot: &str, serial: &str) -> Arc<PersistentAdbShell> {
        let mut pool = self.android_shell_pool.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = pool.get(slot) {
            return c.clone();
        }
        let sh = Arc::new(
            PersistentAdbShell::new(self.config.adb_bin.clone(), serial.to_string())
                .with_default_timeout(60_000),
        );
        pool.insert(slot.to_string(), sh.clone());
        sh
    }

    fn get_qmp_client(&self, slot: &str, sock: &Path) -> Arc<PersistentQmpClient> {
        let mut pool = self.qmp_pool.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = pool.get(slot) {
            return c.clone();
        }
        let c = Arc::new(PersistentQmpClient::new(sock));
        pool.insert(slot.to_string(), c.clone());
        c
    }

    fn get_vnc_client(&self, slot: &str, port: u16) -> Arc<PersistentVncClient> {
        let mut pool = self.vnc_pool.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = pool.get(slot) {
            return c.clone();
        }
        let c = Arc::new(PersistentVncClient::new_local(port));
        pool.insert(slot.to_string(), c.clone());
        c
    }

    // ----- status collection -----

    async fn compute_fleet_status(self: &Arc<Self>) -> FleetStatusReport {
        // Non-blockingly reap exited persistent adb shell / MsUiDaemon children on idle slots.
        let shells: Vec<Arc<PersistentAdbShell>> = self
            .android_shell_pool
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        for sh in shells {
            sh.reap_exited();
        }

        let cfg = &self.config;
        let mut units: Vec<String> = Vec::new();
        for p in &cfg.android_prod {
            units.push(p.unit.clone());
        }
        for idx in &cfg.android_pool_slots {
            units.push(format!("vm-android@{idx}.service"));
        }
        for vmid in &cfg.win11_vm_ids {
            units.push(format!("vm-pool@{vmid}.service"));
        }
        for lv in &cfg.linux_vms {
            units.push(format!("vm-pool@{}.service", lv.vmid));
        }

        let units_for_sys = units.clone();
        let sys_fut = async move {
            tokio::task::spawn_blocking(move || query_systemd_units(&units_for_sys))
                .await
                .unwrap_or_default()
        };
        let proc_fut = async {
            tokio::task::spawn_blocking(|| {
                let snap = ProcSnapshot::scan();
                let ignored = collect_ignored_socket_inodes(&snap);
                let estab = count_loopback_established(&ignored);
                (snap, estab)
            })
            .await
        };
        let adb_fut = async {
            let adb_bin = cfg.adb_bin.clone();
            if !adb_bin.trim().is_empty() && Path::new(&adb_bin).exists() {
                tokio::time::timeout(
                    Duration::from_millis(4500),
                    adb_exec(&adb_bin, "", &["devices"], 4000),
                )
                .await
                .ok()
                .and_then(|r| r.ok())
                .unwrap_or_default()
            } else {
                String::new()
            }
        };
        let health_fut = async {
            let url = format!("{}/health", cfg.mobile_sandbox_url.trim_end_matches('/'));
            self.http.get_json(&url, &[], 2000).await.ok().map(|(_, v)| v)
        };
        let ios_list_fut = async {
            self.ios_driver
                .list_devices()
                .await
                .unwrap_or_else(|_| json!({ "phones": [] }))
        };
        let ios_pool_fut = async {
            let pool = cfg.ios_host.pool.clone();
            if pool.trim().is_empty() {
                json!({ "members": [] })
            } else {
                self.ios_driver
                    .pool_status(pool.trim())
                    .await
                    .unwrap_or_else(|_| json!({ "members": [] }))
            }
        };
        let mac_list_fut = async {
            self.macos_driver
                .list_devices()
                .await
                .unwrap_or_else(|_| json!({ "phones": [] }))
        };

        let (unit_map, proc_res, adb_stdout, health, ios_list, ios_pool, mac_list) = tokio::join!(
            sys_fut,
            proc_fut,
            adb_fut,
            health_fut,
            ios_list_fut,
            ios_pool_fut,
            mac_list_fut
        );
        let (snap, estab) = proc_res.unwrap_or_else(|_| {
            (
                ProcSnapshot { procs: HashMap::new(), clk_tck: 100, page_size: 4096, sampled_at_ms: now_ms() },
                HashMap::new(),
            )
        });
        let proc_ts = if snap.sampled_at_ms > 0 { snap.sampled_at_ms } else { now_ms() };

        let mut adb_online: HashSet<String> = HashSet::new();
        for line in adb_stdout.lines().skip(1) {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 2 && parts[1] == "device" {
                adb_online.insert(parts[0].to_string());
            }
        }

        let mut ms_slots: HashMap<String, Value> = HashMap::new();
        if let Some(slots) = health.as_ref().and_then(|h| h.get("slots")).and_then(Value::as_array) {
            for s in slots {
                if let Some(id) = s.get("phone_id").and_then(Value::as_str) {
                    ms_slots.insert(id.to_string(), s.clone());
                }
            }
        }

        let phones_of = |v: &Value| -> HashMap<String, Value> {
            let mut out = HashMap::new();
            let arr = v
                .get("phones")
                .and_then(Value::as_array)
                .or_else(|| v.get("devices").and_then(Value::as_array))
                .or_else(|| v.as_array());
            if let Some(arr) = arr {
                for p in arr {
                    if let Some(name) = p.get("name").and_then(Value::as_str).or_else(|| p.get("phone").and_then(Value::as_str)) {
                        out.insert(name.to_string(), p.clone());
                    }
                }
            }
            out
        };
        let ios_map = phones_of(&ios_list);
        let mac_map = phones_of(&mac_list);
        let mut ios_pool_map: HashMap<String, Value> = HashMap::new();
        if let Some(members) = ios_pool.get("members").and_then(Value::as_array) {
            for m in members {
                if let Some(phone) = m.get("phone").and_then(Value::as_str) {
                    ios_pool_map.insert(phone.to_string(), m.clone());
                }
            }
        }

        let unit_of = |u: &str| -> (String, u32) {
            unit_map.get(u).cloned().unwrap_or(("unknown".to_string(), 0))
        };
        let host_label = if cfg.host_name.trim().is_empty() {
            crate::types::default_hostname()
        } else {
            cfg.host_name.clone()
        };
        let vm_tools = Path::new(&cfg.vm_tools_dir);
        let qemu_unit_or_pid = |state: String, upid: u32, inst: &Path| -> (String, u32) {
            if state == "active" && upid > 0 {
                return (state, upid);
            }
            if let Some(pid) = read_qemu_pid(inst) {
                if Path::new(&format!("/proc/{pid}")).exists() {
                    return ("running*".to_string(), pid);
                }
            }
            (state, upid)
        };
        let is_online = |state: &str| matches!(state, "active" | "running" | "running*" | "ready");

        struct SlotBuilder {
            slot: String,
            host: String,
            platform: String,
            os: String,
            unit: String,
            state: String,
            cpu_pct: f64,
            ram_mib: u64,
            active_conns: u32,
            usage: String,
            endpoint: String,
        }
        impl SlotBuilder {
            fn finish(self) -> SlotStatus {
                SlotStatus {
                    slot: self.slot,
                    host: self.host,
                    platform: self.platform,
                    os: self.os,
                    unit: self.unit,
                    state: self.state,
                    cpu_pct: self.cpu_pct,
                    ram_mib: self.ram_mib,
                    active_conns: self.active_conns,
                    lease: None,
                    usage: self.usage,
                    endpoint: self.endpoint,
                }
            }
        }

        let mut slots: Vec<SlotStatus> = Vec::new();

        for p in &cfg.android_prod {
            let (state, pid) = unit_of(&p.unit);
            let (cpu, ram) = if pid > 0 {
                self.cpu_tracker.sample_tree_stats(&snap, &p.slot, pid, proc_ts)
            } else {
                (0.0, 0)
            };
            let vm_state = ms_slots
                .get(&p.id)
                .and_then(|s| s.get("vm_state").and_then(Value::as_str))
                .map(String::from)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| {
                    if adb_online.contains(&format!("emulator-{}", p.adb_port)) {
                        "ONLINE".to_string()
                    } else {
                        String::new()
                    }
                });
            let tag = p.label.clone().filter(|s| !s.is_empty()).unwrap_or_else(|| "MANAGED".into());
            let usage = if vm_state.is_empty() {
                tag
            } else {
                format!("{tag}({vm_state})")
            };
            slots.push(
                SlotBuilder {
                    slot: p.slot.clone(),
                    host: host_label.clone(),
                    platform: "android".into(),
                    os: p.os.clone(),
                    unit: p.unit.clone(),
                    state,
                    cpu_pct: cpu,
                    ram_mib: ram,
                    active_conns: 0,
                    usage,
                    endpoint: format!("adb:{} grpc:{}", p.adb_port, p.grpc_port),
                }
                .finish(),
            );
        }

        for idx in &cfg.android_pool_slots {
            let adb_p = 5568u16.saturating_add(idx.saturating_mul(2));
            let grpc_p = 8568u16.saturating_add(idx.saturating_mul(2));
            let unit = format!("vm-android@{idx}.service");
            let (state, pid) = unit_of(&unit);
            let slot_name = format!("android-a{idx}");
            let (cpu, ram) = if pid > 0 {
                self.cpu_tracker.sample_tree_stats(&snap, &slot_name, pid, proc_ts)
            } else {
                (0.0, 0)
            };
            let active_conns = estab.get(&grpc_p).copied().unwrap_or(0);
            let booting = !adb_online.contains(&format!("emulator-{adb_p}")) && state == "active";
            let cpu_tenths = (cpu.max(0.0).min(2_000_000.0) * 10.0).floor() as i32;
            let usage = match mobile_sandbox_classify_slot_usage(
                is_online(&state),
                false,
                booting,
                active_conns as i32,
                cpu_tenths,
            ) {
                MobileSandboxSlotUsageClass::ActiveConn => format!("BUSY({active_conns} conn)"),
                MobileSandboxSlotUsageClass::ExtraLabel => "BOOTING".to_string(),
                MobileSandboxSlotUsageClass::BusyCpu => format!("BUSY({}% CPU)", cpu.round() as i64),
                MobileSandboxSlotUsageClass::Leased
                | MobileSandboxSlotUsageClass::Idle
                | MobileSandboxSlotUsageClass::Offline => "IDLE".to_string(),
            };
            slots.push(
                SlotBuilder {
                    slot: slot_name,
                    host: host_label.clone(),
                    platform: "android".into(),
                    os: "Android 16.1 (36.1)".into(),
                    unit,
                    state,
                    cpu_pct: cpu,
                    ram_mib: ram,
                    active_conns,
                    usage,
                    endpoint: format!("adb:{adb_p} grpc:{grpc_p}"),
                }
                .finish(),
            );
        }

        for name in &cfg.ios_host.slots {
            let dev = ios_map.get(name).cloned().unwrap_or_else(|| json!({}));
            let pl = ios_pool_map.get(name).cloned().unwrap_or_else(|| json!({}));
            let holder = pl.get("holder").and_then(Value::as_str).unwrap_or("").trim().to_string();
            let extra = if holder.is_empty() { String::new() } else { format!("POOL_TAKEN({holder})") };
            let state = dev
                .get("state")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("offline")
                .to_string();
            let cpu = payload_f64(&dev, "cpu_pct").unwrap_or(0.0);
            let cpu = (cpu * 10.0).round() / 10.0;
            let ram = payload_f64(&dev, "memory_mb").unwrap_or(0.0).round() as u64;
            let dev_os = dev.get("os").and_then(Value::as_str).filter(|s| !s.is_empty()).unwrap_or("iOS 27.2");
            let dev_model = dev
                .get("model")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("iPhone 17 Pro");
            let cpu_tenths = (cpu.max(0.0).min(2_000_000.0) * 10.0).floor() as i32;
            let usage = match mobile_sandbox_classify_slot_usage(
                is_online(&state),
                false,
                !extra.is_empty(),
                0,
                cpu_tenths,
            ) {
                MobileSandboxSlotUsageClass::ExtraLabel => extra,
                MobileSandboxSlotUsageClass::BusyCpu => format!("BUSY({}% CPU)", cpu.round() as i64),
                MobileSandboxSlotUsageClass::Idle => "IDLE".to_string(),
                MobileSandboxSlotUsageClass::Leased
                | MobileSandboxSlotUsageClass::ActiveConn
                | MobileSandboxSlotUsageClass::Offline => state.clone(),
            };
            slots.push(
                SlotBuilder {
                    slot: name.clone(),
                    host: format!("{host_label}(vm-13)"),
                    platform: "ios".into(),
                    os: format!("{dev_os} {dev_model}"),
                    unit: "vm-13:x86sim-pool".into(),
                    state,
                    cpu_pct: cpu,
                    ram_mib: ram,
                    active_conns: 0,
                    usage,
                    endpoint: format!("hub:7380 phone={name}"),
                }
                .finish(),
            );
        }

        for name in &cfg.macos_host.slots {
            let dev = mac_map.get(name).cloned().unwrap_or_else(|| json!({}));
            let state = dev
                .get("state")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("offline")
                .to_string();
            let cpu = payload_f64(&dev, "cpu_pct").unwrap_or(0.0);
            let cpu = (cpu * 10.0).round() / 10.0;
            let ram = payload_f64(&dev, "memory_mb").unwrap_or(0.0).round() as u64;
            let dev_os = dev.get("os").and_then(Value::as_str).filter(|s| !s.is_empty()).unwrap_or("macOS 27.3.1");
            let cpu_tenths = (cpu.max(0.0).min(2_000_000.0) * 10.0).floor() as i32;
            let usage = match mobile_sandbox_classify_slot_usage(is_online(&state), false, false, 0, cpu_tenths) {
                MobileSandboxSlotUsageClass::BusyCpu => format!("BUSY({}% CPU)", cpu.round() as i64),
                MobileSandboxSlotUsageClass::Idle => "IDLE".to_string(),
                MobileSandboxSlotUsageClass::Leased
                | MobileSandboxSlotUsageClass::ActiveConn
                | MobileSandboxSlotUsageClass::ExtraLabel
                | MobileSandboxSlotUsageClass::Offline => state.clone(),
            };
            slots.push(
                SlotBuilder {
                    slot: name.clone(),
                    host: format!("{host_label}(vm-14)"),
                    platform: "macos".into(),
                    os: format!("{dev_os} M1"),
                    unit: "vm-14:x86sim-macos".into(),
                    state,
                    cpu_pct: cpu,
                    ram_mib: ram,
                    active_conns: 0,
                    usage,
                    endpoint: format!("hub:7381 phone={name}"),
                }
                .finish(),
            );
        }

        for vmid in &cfg.win11_vm_ids {
            let vmid = *vmid;
            let inst = vm_tools.join("instances").join(format!("vm-{vmid}"));
            let unit = format!("vm-pool@{vmid}.service");
            let (ustate, upid) = unit_of(&unit);
            let (state, pid) = qemu_unit_or_pid(ustate, upid, &inst);
            let slot_name = format!("win11-{vmid}");
            let (cpu, ram) = if pid > 0 {
                self.cpu_tracker.sample_tree_stats(&snap, &slot_name, pid, proc_ts)
            } else {
                (0.0, 0)
            };
            let ssh_p = 22200u16.saturating_add(vmid);
            let rdp_p = 33900u16.saturating_add(vmid);
            let vnc_p = 5900u16.saturating_add(vmid);
            let active_conns: u32 = [ssh_p, rdp_p, vnc_p]
                .iter()
                .map(|p| estab.get(p).copied().unwrap_or(0))
                .sum();
            let cpu_tenths = (cpu.max(0.0).min(2_000_000.0) * 10.0).floor() as i32;
            let usage = match mobile_sandbox_classify_slot_usage(
                is_online(&state),
                false,
                false,
                active_conns as i32,
                cpu_tenths,
            ) {
                MobileSandboxSlotUsageClass::ActiveConn => format!("ACTIVE({active_conns} conn)"),
                MobileSandboxSlotUsageClass::BusyCpu => format!("BUSY({}% CPU)", cpu.round() as i64),
                MobileSandboxSlotUsageClass::Idle => "IDLE".to_string(),
                MobileSandboxSlotUsageClass::Leased
                | MobileSandboxSlotUsageClass::ExtraLabel
                | MobileSandboxSlotUsageClass::Offline => state.to_uppercase(),
            };
            slots.push(
                SlotBuilder {
                    slot: slot_name,
                    host: host_label.clone(),
                    platform: "windows".into(),
                    os: "Win11 24H2 LTSC".into(),
                    unit,
                    state,
                    cpu_pct: cpu,
                    ram_mib: ram,
                    active_conns,
                    usage,
                    endpoint: format!("ssh:{ssh_p} rdp:{rdp_p} vnc:{vnc_p}"),
                }
                .finish(),
            );
        }

        for lv in &cfg.linux_vms {
            let inst = vm_tools.join("instances").join(format!("vm-{}", lv.vmid));
            let unit = format!("vm-pool@{}.service", lv.vmid);
            let (ustate, upid) = unit_of(&unit);
            let (state, pid) = qemu_unit_or_pid(ustate, upid, &inst);
            let (cpu, ram) = if pid > 0 {
                self.cpu_tracker.sample_tree_stats(&snap, &lv.slot, pid, proc_ts)
            } else {
                (0.0, 0)
            };
            let ssh_p = 22200u16.saturating_add(lv.vmid);
            let rdp_p = 33900u16.saturating_add(lv.vmid);
            let vnc_p = 5900u16.saturating_add(lv.vmid);
            let active_conns: u32 = [ssh_p, rdp_p, vnc_p]
                .iter()
                .map(|p| estab.get(p).copied().unwrap_or(0))
                .sum();
            let cpu_tenths = (cpu.max(0.0).min(2_000_000.0) * 10.0).floor() as i32;
            let usage = match mobile_sandbox_classify_slot_usage(
                is_online(&state),
                false,
                !lv.role.is_empty(),
                active_conns as i32,
                cpu_tenths,
            ) {
                MobileSandboxSlotUsageClass::ActiveConn => format!("ACTIVE({active_conns} conn)"),
                MobileSandboxSlotUsageClass::ExtraLabel => lv.role.clone(),
                MobileSandboxSlotUsageClass::BusyCpu => format!("BUSY({}% CPU)", cpu.round() as i64),
                MobileSandboxSlotUsageClass::Idle => "IDLE".to_string(),
                MobileSandboxSlotUsageClass::Leased | MobileSandboxSlotUsageClass::Offline => state.to_uppercase(),
            };
            slots.push(
                SlotBuilder {
                    slot: lv.slot.clone(),
                    host: host_label.clone(),
                    platform: "linux".into(),
                    os: lv.os.clone(),
                    unit,
                    state,
                    cpu_pct: cpu,
                    ram_mib: ram,
                    active_conns,
                    usage,
                    endpoint: format!("ssh:{ssh_p} rdp:{rdp_p} vnc:{vnc_p}"),
                }
                .finish(),
            );
        }

        for arm in &cfg.arm64_remote {
            slots.push(
                SlotBuilder {
                    slot: arm.slot.clone(),
                    host: arm.host.clone(),
                    platform: "linux".into(),
                    os: "Debian 12 aarch64".into(),
                    unit: arm.unit.clone(),
                    state: "remote".into(),
                    cpu_pct: 0.0,
                    ram_mib: 0,
                    active_conns: 0,
                    usage: "REMOTE_MANAGED".into(),
                    endpoint: arm.endpoint.clone(),
                }
                .finish(),
            );
        }

        let mut summary: HashMap<String, usize> = HashMap::new();
        for p in VM_PLATFORMS {
            summary.insert(p.to_string(), 0);
        }
        for s in &slots {
            *summary.entry(s.platform.clone()).or_insert(0) += 1;
        }
        let transports = json!({
            "ios": ios_list.get("transport").and_then(Value::as_str).unwrap_or("none"),
            "macos": mac_list.get("transport").and_then(Value::as_str).unwrap_or("none"),
        });
        let report = FleetStatusReport {
            ok: true,
            timestamp: now_iso(),
            leases_file: cfg.leases_file.clone(),
            platforms: VM_PLATFORMS.iter().map(|s| s.to_string()).collect(),
            summary,
            total: slots.len(),
            slots,
            cached: false,
            transports,
        };
        {
            let mut cache = self.status_cache.lock().unwrap_or_else(|e| e.into_inner());
            *cache = Some(CachedStatus { report: report.clone(), at_ms: now_ms() });
        }
        report
    }

    async fn compute_fleet_status_serialized(self: &Arc<Self>) -> FleetStatusReport {
        let _guard = self.status_compute_lock.lock().await;
        self.compute_fleet_status().await
    }

    async fn get_fleet_status_impl(self: &Arc<Self>, fresh: bool) -> FleetStatusReport {
        let now = now_ms();
        self.last_status_read_ms.store(now, Ordering::Relaxed);
        let cached = self.status_cache.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let age_ms = cached.as_ref().map(|c| now.saturating_sub(c.at_ms) as i64).unwrap_or(-1);
        let cache_decision = mobile_sandbox_decide_status_cache(
            cached.is_some(),
            age_ms,
            fresh,
            STATUS_CACHE_TTL_MS as i64,
            STATUS_MAX_STALE_MS as i64,
        );
        if cache_decision != MobileSandboxStatusCacheDecision::SyncRefresh {
            if let Some(c) = cached {
                if cache_decision == MobileSandboxStatusCacheDecision::StaleWhileRevalidate {
                    if self
                        .status_refresh_inflight
                        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                        .is_ok()
                    {
                        let inner = self.clone();
                        tokio::spawn(async move {
                            struct ResetInflight<'a>(&'a AtomicBool);
                            impl Drop for ResetInflight<'_> {
                                fn drop(&mut self) {
                                    self.0.store(false, Ordering::SeqCst);
                                }
                            }
                            let _reset = ResetInflight(&inner.status_refresh_inflight);
                            let _ = inner.compute_fleet_status_serialized().await;
                        });
                    }
                }
                let mut report = c.report;
                overlay_leases(&mut report, Path::new(&self.config.leases_file));
                report.cached = true;
                return report;
            }
        }
        let mut report = self.compute_fleet_status_serialized().await;
        overlay_leases(&mut report, Path::new(&self.config.leases_file));
        report.cached = false;
        report
    }
}

pub struct VmFleetManager {
    inner: Arc<FleetInner>,
}

impl VmFleetManager {
    pub fn new(config: FleetConfig) -> Self {
        Self { inner: Arc::new(FleetInner::new(config)) }
    }

    pub fn config(&self) -> &FleetConfig {
        &self.inner.config
    }

    pub fn start_background_tasks(self: &Arc<Self>) {
        if self.inner.bg_started.swap(true, Ordering::SeqCst) {
            return;
        }
        let inner = self.inner.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(BACKGROUND_REFRESH_SECS));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                interval.tick().await;
                let last = inner.last_status_read_ms.load(Ordering::Relaxed);
                if last == 0 {
                    continue;
                }
                let now = now_ms();
                if now.saturating_sub(last) < STATUS_ACTIVE_WINDOW_MS {
                    if inner
                        .status_refresh_inflight
                        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                        .is_ok()
                    {
                        struct ResetInflight<'a>(&'a AtomicBool);
                        impl Drop for ResetInflight<'_> {
                            fn drop(&mut self) {
                                self.0.store(false, Ordering::SeqCst);
                            }
                        }
                        let _reset = ResetInflight(&inner.status_refresh_inflight);
                        let _ = inner.compute_fleet_status_serialized().await;
                    }
                }
            }
        });
    }

    pub async fn get_fleet_status(&self, fresh: bool) -> FleetStatusReport {
        self.inner.get_fleet_status_impl(fresh).await
    }

    pub fn get_capabilities(&self, slot: Option<&str>) -> Value {
        let caps = platform_capabilities_json();
        let Some(raw) = slot.map(str::trim).filter(|s| !s.is_empty()) else {
            return json!({ "ok": true, "platforms": caps });
        };
        match resolve_slot_target(&self.inner.config, raw) {
            Ok(t) => {
                if let Some(e) = remote_err_for_target(&t) {
                    return api_err_with_status(&e);
                }
                let platform = t.platform();
                let mut out = Map::new();
                out.insert("ok".into(), json!(true));
                out.insert("slot".into(), json!(raw));
                if let Some(Value::Object(obj)) = caps.get(platform) {
                    for (k, v) in obj {
                        out.insert(k.clone(), v.clone());
                    }
                }
                out.insert("platform".into(), json!(platform));
                let vp = self.inner.current_viewport(raw, platform);
                out.insert("viewport".into(), serde_json::to_value(vp).unwrap_or(json!({})));
                out.insert("is_host_vm".into(), json!(t.is_host_vm()));
                let role = t.role();
                if !role.is_empty() {
                    out.insert("role".into(), json!(role));
                }
                Value::Object(out)
            }
            Err(e) => api_err_with_status(&e),
        }
    }

    pub fn probe_host(&self) -> Value {
        let vm_tools = Path::new(&self.inner.config.vm_tools_dir);
        let desktop = probe_desktop_host(vm_tools);
        let android = probe_android_host(&self.inner.config.adb_bin);
        json!({
            "ok": true,
            "host_name": self.inner.config.host_name,
            "vm_tools_dir": self.inner.config.vm_tools_dir,
            "android": android,
            "desktop": desktop,
        })
    }

    pub fn claim_slot(&self, slot: &str, by: &str, purpose: &str, ttl_min: u64, force: bool) -> Value {
        let purpose_opt = if purpose.trim().is_empty() { None } else { Some(purpose) };
        match pm_claim_slot(
            &self.inner.config,
            slot,
            by,
            purpose_opt,
            Some(ttl_min.max(1) as f64),
            force,
        ) {
            Ok(lease) => json!({ "ok": true, "status": 200, "slot": slot.trim(), "lease": lease }),
            Err(e) => {
                let mut v = api_err_with_status(&e);
                if e.code == "slot_claimed" {
                    let clean = slot.trim();
                    if let Ok(leases) = pm_load_leases(Path::new(&self.inner.config.leases_file), now_ms(), false) {
                        if let Some(lease) = leases.get(clean) {
                            if let Some(obj) = v.as_object_mut() {
                                obj.insert("lease".into(), serde_json::to_value(lease).unwrap_or(Value::Null));
                            }
                        }
                    }
                }
                v
            }
        }
    }

    pub fn release_slot(&self, slot: &str, by: &str, force: bool) -> Value {
        match pm_release_slot(&self.inner.config, slot, by, force) {
            Ok(mut v) => {
                if let Some(obj) = v.as_object_mut() {
                    obj.entry("status").or_insert(json!(200));
                }
                v
            }
            Err(e) => api_err_with_status(&e),
        }
    }

    pub fn check_lease_access(&self, slot: &str, owner: &str) -> Result<(), ApiError> {
        pm_check_lease_access(&self.inner.config, slot, owner)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn capture_slot_frame(
        &self,
        slot: &str,
        format: &str,
        width: u32,
        height: u32,
        fresh: bool,
        settle: bool,
        som: bool,
        source: &str,
    ) -> Result<FrameResult, ApiError> {
        self.inner
            .capture_slot_frame(slot, format, width, height, fresh, settle, som, source)
            .await
    }

    pub async fn exec_slot_action(&self, slot: &str, payload: &Value) -> Result<Value, ApiError> {
        self.inner.exec_slot_action_impl(slot, payload).await
    }

    pub async fn exec_batch(&self, ops: &[Value]) -> Value {
        self.inner.exec_batch_impl(ops).await
    }

    pub async fn rl_reset(&self, slot: &str, opts: &Value, binary_frame: bool) -> Result<Value, ApiError> {
        self.inner.rl_reset_impl(slot, opts, binary_frame).await
    }

    pub async fn rl_step(&self, slot: &str, opts: &Value, binary_frame: bool) -> Result<Value, ApiError> {
        self.inner.rl_step_impl(slot, opts, binary_frame).await
    }

    pub async fn rl_observe(&self, slot: &str, opts: &Value, binary_frame: bool) -> Result<Value, ApiError> {
        self.inner.rl_observe_impl(slot, opts, binary_frame).await
    }

    pub async fn rl_batch(&self, ops: &[Value], binary_frame: bool) -> Value {
        self.inner.rl_batch_impl(ops, binary_frame).await
    }

    pub fn rl_trajectory(&self, slot: &str) -> Value {
        let s = slot.trim();
        let rt = self
            .inner
            .rl_runtime
            .lock()
            .ok()
            .and_then(|m| m.get(s).cloned());
        match rt {
            Some(ep) => json!({
                "ok": true,
                "slot": s,
                "platform": ep.platform,
                "episode_id": ep.episode_id,
                "done": ep.done,
                "count": ep.trajectory.len(),
                "trajectory": ep.trajectory,
            }),
            None => json!({ "ok": true, "slot": s, "episode_id": "", "count": 0, "trajectory": [] }),
        }
    }

    pub fn rl_stats(&self) -> Value {
        let mut v = self.inner.rl_store.get_stats();
        if let Some(obj) = v.as_object_mut() {
            obj.insert("batches".into(), json!(self.inner.rl_batches.load(Ordering::Relaxed)));
        }
        v
    }

    pub fn clear_rl_slot(&self, slot: &str) {
        let s = slot.trim();
        if let Ok(mut m) = self.inner.rl_runtime.lock() {
            m.remove(s);
        }
        self.inner.rl_store.clear_slot(s);
    }

    pub fn list_android_legacy_slots(&self) -> Vec<AndroidSlotSpec> {
        self.inner
            .config
            .android_prod
            .iter()
            .map(|p| AndroidSlotSpec {
                id: p.id.clone(),
                slot: p.slot.clone(),
                avd: p.id.clone(),
                adb_port: p.adb_port,
                grpc_port: p.grpc_port,
                serial: format!("emulator-{}", p.adb_port),
                width: 540,
                height: 960,
            })
            .collect()
    }

    pub fn android_slot_spec(&self, id: &str) -> Option<AndroidSlotSpec> {
        self.list_android_legacy_slots()
            .into_iter()
            .find(|s| s.id == id || s.slot == id)
    }

    pub fn android_grpc_client(&self, id: &str) -> Option<Arc<EmulatorGrpcClient>> {
        if let Some(spec) = self.android_slot_spec(id) {
            return Some(self.inner.get_android_grpc(&spec.slot, spec.grpc_port));
        }
        match resolve_slot_target(&self.inner.config, id) {
            Ok(SlotTarget::Android { slot, grpc_port, .. }) => {
                Some(self.inner.get_android_grpc(&slot, grpc_port))
            }
            _ => None,
        }
    }

    pub fn android_adb_shell(&self, id: &str) -> Option<Arc<PersistentAdbShell>> {
        if let Some(spec) = self.android_slot_spec(id) {
            return Some(self.inner.get_android_shell(&spec.slot, &spec.serial));
        }
        match resolve_slot_target(&self.inner.config, id) {
            Ok(SlotTarget::Android { slot, serial, .. }) => Some(self.inner.get_android_shell(&slot, &serial)),
            _ => None,
        }
    }

    pub fn invalidate_frame_cache(&self, slot: &str) {
        self.inner.invalidate_frame_cache(slot);
    }
}

fn api_err_with_status(e: &ApiError) -> Value {
    let mut v = e.to_json();
    if let Some(obj) = v.as_object_mut() {
        obj.insert("status".into(), json!(e.status));
    }
    v
}

// ---------------------------------------------------------------------------
// Frame capture (500ms cache, zero blocking on Tokio runtime)
// ---------------------------------------------------------------------------

impl FleetInner {
    #[allow(clippy::too_many_arguments)]
    async fn capture_slot_frame(
        self: &Arc<Self>,
        slot: &str,
        format: &str,
        width: u32,
        height: u32,
        fresh: bool,
        settle: bool,
        som: bool,
        source: &str,
    ) -> Result<FrameResult, ApiError> {
        let t = resolve_slot_target(&self.config, slot)?;
        if let Some(e) = remote_err_for_target(&t) {
            return Err(e);
        }
        let fmt = if format == "jpeg" || format == "rgb888" { format } else { "png" };
        let w = if width > 0 { width.min(2560) } else { 0 };
        let h = if height > 0 { height.min(1600) } else { 0 };
        let epoch = self
            .frame_epochs
            .lock()
            .ok()
            .and_then(|m| m.get(slot).copied())
            .unwrap_or(0);
        let cache_key = format!("{slot}|{fmt}|{w}x{h}|som={som}|src={source}");
        if !fresh {
            let hit = self
                .frame_cache
                .lock()
                .ok()
                .and_then(|m| m.get(&cache_key).cloned());
            if let Some(hit) = hit {
                if hit.epoch == epoch && now_ms().saturating_sub(hit.at_ms) <= FRAME_CACHE_MS {
                    let mut frame = hit.frame;
                    frame.cached = true;
                    return Ok(frame);
                }
            }
        }

        let platform = t.platform();
        let mut frame: FrameResult;
        match &t {
            SlotTarget::Ios { phone, .. } | SlotTarget::MacOs { phone, .. } => {
                let driver: &X86SimDriver = if matches!(t, SlotTarget::Ios { .. }) {
                    &self.ios_driver
                } else {
                    &self.macos_driver
                };
                let xfmt = if fmt == "jpeg" { "jpeg" } else { "png" };
                let buf = driver
                    .screenshot(phone, xfmt)
                    .await
                    .map_err(|e| ApiError::new(502, "screenshot_failed", e))?;
                let transport = if driver.has_hub() { "x86sim-hub-mcp" } else { "x86sim-cli" };
                frame = FrameResult {
                    buffer: buf,
                    content_type: if xfmt == "jpeg" { "image/jpeg" } else { "image/png" }.into(),
                    format: xfmt.into(),
                    width: 0,
                    height: 0,
                    viewport: None,
                    frame_hash: String::new(),
                    cached: false,
                    som: false,
                    transport: transport.into(),
                };
            }
            SlotTarget::Windows { vmid, vnc_port, qmp_sock, .. }
            | SlotTarget::Linux { vmid, vnc_port, qmp_sock, .. } => {
                let d_fmt = if fmt == "rgb888" { "rgb888" } else { "png" };
                let mut captured: Option<FrameResult> = None;
                let mut last_err = String::new();
                if source == "agent" {
                    let port = 17700u16.saturating_add(*vmid);
                    if let Ok((_, val)) = self
                        .agent
                        .get_json(slot, port, "/screenshot", 8000)
                        .await
                    {
                        let b64 = val
                            .get("data_base64")
                            .or_else(|| val.get("content_base64"))
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        if let Some(bytes) = b64_decode(b64) {
                            if d_fmt != "rgb888" && bytes.len() >= 32 {
                                captured = Some(FrameResult {
                                    buffer: bytes,
                                    content_type: "image/png".into(),
                                    format: "png".into(),
                                    width: 0,
                                    height: 0,
                                    viewport: None,
                                    frame_hash: String::new(),
                                    cached: false,
                                    som: false,
                                    transport: "desktop-agent".into(),
                                });
                            }
                        }
                    }
                }
                if captured.is_none() && source != "qmp" && *vnc_port > 0 {
                    let vnc = self.get_vnc_client(slot, *vnc_port);
                    if d_fmt == "rgb888" {
                        match vnc.capture_rgb(true).await {
                            Ok((vw, vh, rgb)) => {
                                captured = Some(FrameResult {
                                    buffer: rgb,
                                    content_type: "application/octet-stream".into(),
                                    format: "rgb888".into(),
                                    width: vw,
                                    height: vh,
                                    viewport: None,
                                    frame_hash: String::new(),
                                    cached: false,
                                    som: false,
                                    transport: "vnc-rfb".into(),
                                });
                            }
                            Err(e) => last_err = e,
                        }
                    } else {
                        match vnc.capture_png(fresh).await {
                            Ok((vw, vh, png, enc_cached)) => {
                                captured = Some(FrameResult {
                                    buffer: png,
                                    content_type: "image/png".into(),
                                    format: "png".into(),
                                    width: vw,
                                    height: vh,
                                    viewport: None,
                                    frame_hash: String::new(),
                                    cached: enc_cached && !fresh,
                                    som: false,
                                    transport: "vnc-rfb".into(),
                                });
                            }
                            Err(e) => last_err = e,
                        }
                    }
                }
                if captured.is_none() {
                    let qmp = self.get_qmp_client(slot, qmp_sock);
                    let sock_dir = qmp_sock.parent().map(Path::to_path_buf);
                    let tmp_dir = match sock_dir {
                        Some(d) if d.exists() => d,
                        _ => std::env::temp_dir(),
                    };
                    let ppm_path = tmp_dir.join(format!("ms-screendump-{slot}-{}.ppm", now_ms()));
                    match qmp.screendump(&ppm_path).await {
                        Ok(ppm) => {
                            let want_rgb = d_fmt == "rgb888";
                            match tokio::task::spawn_blocking(move || -> Result<(Vec<u8>, u32, u32), String> {
                                let png = ppm_to_png(&ppm)?;
                                if want_rgb {
                                    let dec = decode_png_rgb(&png)?;
                                    Ok((dec.pixels, dec.width, dec.height))
                                } else {
                                    let dims = probe_image_dims(&png).unwrap_or((0, 0));
                                    Ok((png, dims.0, dims.1))
                                }
                            })
                            .await
                            {
                                Ok(Ok((bytes, pw, ph))) => {
                                    captured = Some(FrameResult {
                                        buffer: bytes,
                                        content_type: if d_fmt == "rgb888" {
                                            "application/octet-stream"
                                        } else {
                                            "image/png"
                                        }
                                        .into(),
                                        format: d_fmt.into(),
                                        width: pw,
                                        height: ph,
                                        viewport: None,
                                        frame_hash: String::new(),
                                        cached: false,
                                        som: false,
                                        transport: "qmp-persistent".into(),
                                    });
                                }
                                Ok(Err(e)) => last_err = e,
                                Err(e) => last_err = e.to_string(),
                            }
                        }
                        Err(e) => last_err = e,
                    }
                }
                match captured {
                    Some(c) => frame = c,
                    None => {
                        return Err(ApiError::unavailable(
                            "screenshot_failed",
                            format!("VNC/QMP screenshot failed for {slot}: {last_err}"),
                        ))
                    }
                }
            }
            SlotTarget::Android { serial, grpc_port, .. } => {
                let gw = if w > 0 { w } else { 540 };
                let gh = if h > 0 { h } else { 960 };
                let grpc = self.get_android_grpc(slot, *grpc_port);
                let mut result: Option<(Vec<u8>, String, String, u32, u32, String)> = None;
                if fmt == "rgb888" {
                    // Rust driver maps "RGBA8888" -> wire format code 2 (RGB888 per emulator proto).
                    match grpc.get_screenshot("RGBA8888").await {
                        Ok((rw, rh, b)) => {
                            result = Some((
                                b,
                                "rgb888".into(),
                                "application/octet-stream".into(),
                                if rw > 0 { rw } else { gw },
                                if rh > 0 { rh } else { gh },
                                "android-grpc".into(),
                            ));
                        }
                        Err(_) => {
                            if let Ok((rw, rh, b)) = grpc.get_screenshot("png").await {
                                result = Some((
                                    b,
                                    "png".into(),
                                    "image/png".into(),
                                    if rw > 0 { rw } else { gw },
                                    if rh > 0 { rh } else { gh },
                                    "android-grpc".into(),
                                ));
                            }
                        }
                    }
                } else {
                    match grpc.get_screenshot("png").await {
                        Ok((rw, rh, b)) => {
                            result = Some((
                                b,
                                "png".into(),
                                "image/png".into(),
                                if rw > 0 { rw } else { gw },
                                if rh > 0 { rh } else { gh },
                                "android-grpc".into(),
                            ));
                        }
                        Err(_) => {}
                    }
                }
                if result.is_none() {
                    let adb_bin = self.config.adb_bin.clone();
                    let serial_c = serial.clone();
                    let mut cmd = tokio::process::Command::new(&adb_bin);
                    cmd.arg("-s")
                        .arg(&serial_c)
                        .arg("exec-out")
                        .arg("screencap")
                        .arg("-p")
                        .stdin(Stdio::null())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::null())
                        .kill_on_drop(true);
                    let adb_bytes = match cmd.spawn() {
                        Ok(child) => wait_child_output_timeout(
                            child,
                            Duration::from_secs(15),
                            "adb screencap timeout",
                        )
                        .await
                        .ok()
                        .filter(|out| out.status.success() && out.stdout.len() >= 32)
                        .map(|out| out.stdout),
                        Err(_) => None,
                    };
                    match adb_bytes {
                        Some(bytes) => {
                            result = Some((
                                bytes,
                                "png".into(),
                                "image/png".into(),
                                gw,
                                gh,
                                "adb-screencap".into(),
                            ));
                        }
                        None => {
                            return Err(ApiError::unavailable(
                                "screenshot_failed",
                                format!("Android screenshot failed for {slot}"),
                            ))
                        }
                    }
                }
                let (buf, real_fmt, ctype, mut fw, mut fh, transport) = result.unwrap();
                if real_fmt == "png" && (fw == 0 || fh == 0) {
                    if let Some((pw, ph)) = probe_image_dims(&buf) {
                        fw = pw;
                        fh = ph;
                    }
                }
                frame = FrameResult {
                    buffer: buf,
                    content_type: ctype,
                    format: real_fmt,
                    width: fw,
                    height: fh,
                    viewport: None,
                    frame_hash: String::new(),
                    cached: false,
                    som: false,
                    transport,
                };
            }
            SlotTarget::Remote { .. } => unreachable!(),
        }

        if frame.width == 0 || frame.height == 0 {
            if let Some((pw, ph)) = probe_image_dims(&frame.buffer) {
                frame.width = pw;
                frame.height = ph;
            }
        }
        frame.frame_hash = compute_frame_hash(&frame.buffer);
        let last_vp = self.current_viewport_opt(slot);
        let vp = resolve_slot_viewport(platform, last_vp.as_ref(), frame.width, frame.height);
        frame.viewport = Some(vp.clone());

        if som && frame.format == "png" {
            let mut els = self
                .last_snapshot_elements
                .lock()
                .ok()
                .and_then(|m| m.get(slot).cloned())
                .unwrap_or_default();
            if els.is_empty() {
                // Fetch elements directly via platform core to avoid recursive async Send cycles.
                let fetched = self.fetch_som_elements(slot, &t).await;
                if !fetched.is_empty() {
                    els = fetched;
                }
            }
            let png_src = frame.buffer.clone();
            let els_c = els.clone();
            let vp_c = Some(vp);
            match tokio::task::spawn_blocking(move || render_cross_platform_som(&png_src, &els_c, vp_c.as_ref()))
                .await
            {
                Ok(Ok((annotated, _drawn))) => {
                    frame.frame_hash = compute_frame_hash(&annotated);
                    frame.buffer = annotated;
                    frame.som = true;
                }
                Ok(Err(e)) => {
                    return Err(ApiError::internal(format!("SoM render failed: {e}")));
                }
                Err(e) => {
                    return Err(ApiError::internal(format!("SoM render task failed: {e}")));
                }
            }
        }

        let epoch_now = self
            .frame_epochs
            .lock()
            .ok()
            .and_then(|m| m.get(slot).copied())
            .unwrap_or(0);
        if epoch_now == epoch {
            if let Ok(mut cache) = self.frame_cache.lock() {
                cache.insert(
                    cache_key,
                    CachedFrame { frame: frame.clone(), at_ms: now_ms(), epoch },
                );
            }
        }
        Ok(frame)
    }

    fn invalidate(&self, slot: &str) {
        self.invalidate_frame_cache(slot);
    }

    async fn fetch_som_elements(
        self: &Arc<Self>,
        slot: &str,
        t: &SlotTarget,
    ) -> Vec<UiElement> {
        let payload = json!({ "action": "snapshot", "max": 60 });
        let res = match t {
            SlotTarget::Ios { .. } | SlotTarget::MacOs { .. } => {
                self.core_x86sim(slot, t, &payload, "", None, None).await
            }
            SlotTarget::Windows { .. } => {
                self.core_windows(slot, t, &payload, "", None, None).await
            }
            SlotTarget::Linux { .. } => {
                self.core_linux(slot, t, &payload, "", None, None).await
            }
            SlotTarget::Android { .. } => {
                self.core_android(slot, t, &payload, "", None, None).await
            }
            SlotTarget::Remote { .. } => Err(ApiError::bad_request("invalid_slot", "remote")),
        };
        if let Ok(v) = res {
            if let Some(elements_val) = v.get("elements").filter(|e| e.is_array()) {
                let (_, ui_els) = normalize_snapshot_elements(elements_val, t.platform());
                self.last_snapshot_elements
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(slot.to_string(), ui_els.clone());
                return ui_els;
            }
        }
        Vec::new()
    }
}

// ---------------------------------------------------------------------------
// X86Sim (iOS / macOS) Hub MCP helpers
// ---------------------------------------------------------------------------

impl FleetInner {
    async fn x86_call(&self, driver: &X86SimDriver, tool: &str, args: Value) -> Result<Value, ApiError> {
        driver
            .mcp_rpc("tools/call", json!({ "name": tool, "arguments": args }), 20_000)
            .await
            .map_err(|e| ApiError::unavailable("x86sim_hub_unavailable", e))
    }

    async fn x86_call_timeout(
        &self,
        driver: &X86SimDriver,
        tool: &str,
        args: Value,
        timeout_ms: u64,
    ) -> Result<Value, ApiError> {
        driver
            .mcp_rpc("tools/call", json!({ "name": tool, "arguments": args }), timeout_ms)
            .await
            .map_err(|e| ApiError::unavailable("x86sim_hub_unavailable", e))
    }

    async fn x86_tap(
        &self,
        driver: &X86SimDriver,
        phone: &str,
        target: &str,
        after: &str,
    ) -> Result<Value, ApiError> {
        let r = self
            .x86_call(driver, "tap", json!({
                "phone": phone,
                "target": target,
                "after": if after.is_empty() { "none" } else { after },
            }))
            .await?;
        if mcp_is_error(&r) {
            return Ok(json!({
                "ok": false, "phone": phone, "target": target,
                "error": mcp_text(&r), "transport": "hub-mcp"
            }));
        }
        Ok(json!({
            "ok": true, "phone": phone, "target": target,
            "output": mcp_text(&r).trim(), "transport": "hub-mcp"
        }))
    }

    async fn x86_pointer(
        &self,
        driver: &X86SimDriver,
        phone: &str,
        x: Option<f64>,
        y: Option<f64>,
        x2: Option<f64>,
        y2: Option<f64>,
        width: f64,
        height: f64,
        action: &str,
        button: &str,
        steps: Option<f64>,
    ) -> Result<Value, ApiError> {
        let norm_act = action.replace('_', "-");
        if !["click", "move", "at", "down", "up", "right-click", "double-click", "drag", "scroll"]
            .contains(&norm_act.as_str())
        {
            return Err(ApiError::bad_request(
                "invalid_action",
                format!("invalid pointer action: {action}"),
            ));
        }
        let norm_coord = |val: f64, dim: f64| -> f64 {
            if (0.0..=1.0).contains(&val) {
                val
            } else {
                (val / dim.max(1.0)).clamp(0.0, 1.0)
            }
        };
        if norm_act == "move" && x.is_none() {
            let r = self
                .x86_call(driver, "sim_pointer", json!({ "phone": phone, "action": "move", "dx": 0, "dy": 0 }))
                .await?;
            return Ok(json!({
                "ok": !mcp_is_error(&r), "phone": phone, "action": "move", "dx": 0, "dy": 0,
                "output": mcp_text(&r).trim(), "transport": "hub-mcp"
            }));
        }
        let nx = norm_coord(x.unwrap_or(0.0), width);
        let ny = norm_coord(y.unwrap_or(0.0), height);
        if norm_act == "at" || norm_act == "move" {
            let r = self
                .x86_call(driver, "sim_pointer", json!({ "phone": phone, "action": "at", "x": nx, "y": ny }))
                .await?;
            return Ok(json!({
                "ok": !mcp_is_error(&r), "phone": phone, "action": "at", "x": nx, "y": ny,
                "output": mcp_text(&r).trim(), "transport": "hub-mcp"
            }));
        }
        if norm_act == "drag" {
            let ex = norm_coord(x2.unwrap_or(0.0), width);
            let ey = norm_coord(y2.unwrap_or(0.0), height);
            let n = (steps.unwrap_or(6.0).trunc() as i64).clamp(2, 20);
            let _ = self
                .x86_call(driver, "sim_pointer", json!({ "phone": phone, "action": "at", "x": nx, "y": ny }))
                .await;
            let _ = self
                .x86_call(driver, "sim_pointer", json!({ "phone": phone, "action": "down", "button": button }))
                .await;
            for i in 1..=n {
                let px = nx + ((ex - nx) * i as f64) / (n as f64);
                let py = ny + ((ey - ny) * i as f64) / (n as f64);
                let _ = self
                    .x86_call(driver, "sim_pointer", json!({ "phone": phone, "action": "at", "x": px, "y": py }))
                    .await;
            }
            let up = self
                .x86_call(driver, "sim_pointer", json!({ "phone": phone, "action": "up", "button": button }))
                .await?;
            return Ok(json!({
                "ok": !mcp_is_error(&up), "phone": phone, "action": "drag",
                "x": nx, "y": ny, "x2": ex, "y2": ey, "transport": "hub-mcp"
            }));
        }
        if norm_act == "scroll" {
            let _ = self
                .x86_call(driver, "sim_pointer", json!({ "phone": phone, "action": "at", "x": nx, "y": ny }))
                .await;
            let r = self
                .x86_call(driver, "sim_pointer", json!({
                    "phone": phone, "action": "scroll", "dx": 0, "dy": 3
                }))
                .await?;
            return Ok(json!({
                "ok": !mcp_is_error(&r), "phone": phone, "action": "scroll",
                "x": nx, "y": ny, "dx": 0, "dy": 3, "output": mcp_text(&r).trim(), "transport": "hub-mcp"
            }));
        }
        let _ = self
            .x86_call(driver, "sim_pointer", json!({ "phone": phone, "action": "at", "x": nx, "y": ny }))
            .await;
        let mcp_act = if norm_act == "right-click" || norm_act == "double-click" { "click" } else { norm_act.as_str() };
        let btn = if norm_act == "right-click" { "right" } else { button };
        let r = self
            .x86_call(driver, "sim_pointer", json!({ "phone": phone, "action": mcp_act, "button": btn }))
            .await?;
        if norm_act == "double-click" && !mcp_is_error(&r) {
            let _ = self
                .x86_call(driver, "sim_pointer", json!({ "phone": phone, "action": "click", "button": btn }))
                .await;
        }
        if mcp_is_error(&r) {
            return Ok(json!({
                "ok": false, "phone": phone, "action": norm_act,
                "error": mcp_text(&r), "transport": "hub-mcp"
            }));
        }
        Ok(json!({
            "ok": true, "phone": phone, "action": norm_act, "x": nx, "y": ny,
            "output": mcp_text(&r).trim(), "transport": "hub-mcp"
        }))
    }

    async fn x86_swipe(
        &self,
        driver: &X86SimDriver,
        phone: &str,
        payload: &Value,
        x: Option<f64>,
        y: Option<f64>,
        x2: Option<f64>,
        y2: Option<f64>,
        after: &str,
    ) -> Result<Value, ApiError> {
        let mut args = Map::new();
        args.insert("phone".into(), json!(phone));
        args.insert("after".into(), json!(if after.is_empty() { "none" } else { after }));
        let direction = payload_str(payload, "direction").trim().to_lowercase();
        let x1 = payload_f64(payload, "x1").or(x);
        let y1 = payload_f64(payload, "y1").or(y);
        if !direction.is_empty() {
            args.insert("direction".into(), json!(direction));
        } else if let (Some(x1), Some(y1), Some(x2), Some(y2)) = (x1, y1, x2, y2) {
            args.insert("x1".into(), json!(x1.round() as i64));
            args.insert("y1".into(), json!(y1.round() as i64));
            args.insert("x2".into(), json!(x2.round() as i64));
            args.insert("y2".into(), json!(y2.round() as i64));
        } else {
            args.insert("direction".into(), json!("up"));
        }
        let r = self.x86_call(driver, "swipe", Value::Object(args.clone())).await?;
        if mcp_is_error(&r) {
            return Ok(json!({ "ok": false, "phone": phone, "error": mcp_text(&r), "transport": "hub-mcp" }));
        }
        let mut out = args;
        out.insert("ok".into(), json!(true));
        out.insert("output".into(), json!(mcp_text(&r).trim()));
        out.insert("transport".into(), json!("hub-mcp"));
        Ok(Value::Object(out))
    }

    #[allow(clippy::too_many_arguments)]
    async fn x86_scroll(
        &self,
        driver: &X86SimDriver,
        phone: &str,
        payload: &Value,
        x: Option<f64>,
        y: Option<f64>,
        width: f64,
        height: f64,
        after: &str,
    ) -> Result<Value, ApiError> {
        let dir = {
            let d = payload_str(payload, "direction").trim().to_lowercase();
            if d.is_empty() { "down".to_string() } else { d }
        };
        let amt = (payload_f64(payload, "amount").unwrap_or(3.0).trunc() as i64).clamp(1, 20);
        let mut args = Map::new();
        args.insert("phone".into(), json!(phone));
        args.insert("direction".into(), json!(dir));
        args.insert("amount".into(), json!(amt));
        if let Some(xv) = x {
            args.insert("x".into(), json!(xv.round() as i64));
        }
        if let Some(yv) = y {
            args.insert("y".into(), json!(yv.round() as i64));
        }
        args.insert("after".into(), json!(if after.is_empty() { "none" } else { after }));
        let r = self.x86_call(driver, "scroll", Value::Object(args)).await?;
        if !mcp_is_error(&r) {
            return Ok(json!({
                "ok": true, "phone": phone, "direction": dir, "amount": amt,
                "output": mcp_text(&r).trim(), "transport": "hub-mcp"
            }));
        }
        let norm_coord = |val: f64, dim: f64| -> f64 {
            if (0.0..=1.0).contains(&val) { val } else { (val / dim.max(1.0)).clamp(0.0, 1.0) }
        };
        if let (Some(xv), Some(yv)) = (x, y) {
            let _ = self
                .x86_call(driver, "sim_pointer", json!({
                    "phone": phone, "action": "at",
                    "x": norm_coord(xv, width), "y": norm_coord(yv, height)
                }))
                .await;
        }
        let dy = match dir.as_str() {
            "down" => amt * 3,
            "up" => -amt * 3,
            _ => 0,
        };
        let dx = match dir.as_str() {
            "right" => amt * 3,
            "left" => -amt * 3,
            _ => 0,
        };
        let pr = self
            .x86_call(driver, "sim_pointer", json!({
                "phone": phone, "action": "scroll", "dx": dx, "dy": dy
            }))
            .await?;
        if !mcp_is_error(&pr) {
            return Ok(json!({
                "ok": true, "phone": phone, "direction": dir, "amount": amt,
                "method": "sim_pointer-scroll", "output": mcp_text(&pr).trim(), "transport": "hub-mcp"
            }));
        }
        Ok(json!({
            "ok": false, "phone": phone,
            "error": mcp_text(if mcp_is_error(&pr) { &pr } else { &r }),
            "transport": "hub-mcp"
        }))
    }

    async fn x86_type(&self, driver: &X86SimDriver, phone: &str, text: &str) -> Result<Value, ApiError> {
        let r = self
            .x86_call(driver, "type", json!({ "phone": phone, "text": text }))
            .await?;
        if mcp_is_error(&r) {
            return Ok(json!({ "ok": false, "phone": phone, "error": mcp_text(&r), "transport": "hub-mcp" }));
        }
        Ok(json!({
            "ok": true, "phone": phone, "method": "native-type",
            "output": mcp_text(&r).trim(), "transport": "hub-mcp"
        }))
    }

    async fn x86_send_key(
        &self,
        driver: &X86SimDriver,
        phone: &str,
        key_raw: &str,
        after: &str,
    ) -> Result<Value, ApiError> {
        let mapped = map_x86sim_key(key_raw);
        if mapped.is_empty() || !is_safe_x86_key(&mapped) {
            return Err(ApiError::bad_request("invalid_action", format!("invalid key: {key_raw}")));
        }
        let r = self
            .x86_call(driver, "key", json!({
                "phone": phone, "key": mapped, "action": "press",
                "after": if after.is_empty() { "none" } else { after }
            }))
            .await?;
        if mcp_is_error(&r) {
            let msg = mcp_text(&r);
            return Err(ApiError::unavailable(
                "x86sim_key_failed",
                if msg.is_empty() { format!("key {mapped} failed") } else { msg },
            ));
        }
        Ok(json!({
            "ok": true, "phone": phone, "key": mapped, "action": "press",
            "output": mcp_text(&r).trim(), "transport": "hub-mcp"
        }))
    }

    async fn x86_hotkey(
        &self,
        driver: &X86SimDriver,
        phone: &str,
        keys_val: Option<&Value>,
        key_str: &str,
        after: &str,
    ) -> Result<Value, ApiError> {
        let raw = match keys_val {
            Some(Value::Array(arr)) => arr
                .iter()
                .filter_map(Value::as_str)
                .map(map_x86sim_key)
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join("+"),
            Some(Value::String(s)) if !s.trim().is_empty() => s.clone(),
            _ => key_str.to_string(),
        };
        let combo = map_x86sim_key(&raw.trim().replace(char::is_whitespace, "+"));
        if combo.is_empty() {
            return Err(ApiError::bad_request("invalid_action", "hotkey requires non-empty keys"));
        }
        let mut res = self.x86_send_key(driver, phone, &combo, after).await?;
        if let Some(obj) = res.as_object_mut() {
            let parts: Vec<String> = combo.split('+').map(String::from).collect();
            obj.insert("keys".into(), json!(parts));
            obj.insert("combo".into(), json!(combo));
        }
        Ok(res)
    }

    async fn x86_button(
        &self,
        driver: &X86SimDriver,
        phone: &str,
        name: &str,
        ms: Option<f64>,
    ) -> Result<Value, ApiError> {
        let btn = {
            let t = name.trim().to_lowercase();
            if t.is_empty() { "home".to_string() } else { t }
        };
        if !is_safe_x86_key(&btn) {
            return Err(ApiError::bad_request("invalid_action", format!("invalid button: {name}")));
        }
        let mut args = Map::new();
        args.insert("phone".into(), json!(phone));
        args.insert("name".into(), json!(btn));
        if let Some(ms) = ms {
            if ms > 0.0 {
                args.insert("ms".into(), json!(ms.trunc() as i64));
            }
        }
        let r = self.x86_call(driver, "sim_button", Value::Object(args)).await?;
        Ok(json!({
            "ok": !mcp_is_error(&r), "phone": phone, "button": btn,
            "output": mcp_text(&r).trim(), "transport": "hub-mcp"
        }))
    }

    async fn x86_launch(
        &self,
        driver: &X86SimDriver,
        phone: &str,
        bundle_id: &str,
        url: &str,
        args: Option<&Value>,
        after: &str,
    ) -> Result<Value, ApiError> {
        let after_s = if after.is_empty() { "none" } else { after };
        if !url.trim().is_empty() {
            let r = self
                .x86_call(driver, "open_url", json!({ "phone": phone, "url": url, "after": after_s }))
                .await?;
            return Ok(json!({
                "ok": !mcp_is_error(&r), "phone": phone, "url": url,
                "output": mcp_text(&r).trim(), "transport": "hub-mcp"
            }));
        }
        if bundle_id.trim().is_empty() {
            return Err(ApiError::bad_request("invalid_action", "launch requires bundleId or url"));
        }
        let mut a = Map::new();
        a.insert("phone".into(), json!(phone));
        a.insert("bundle_id".into(), json!(bundle_id));
        if let Some(Value::Array(arr)) = args {
            if !arr.is_empty() {
                a.insert("args".into(), Value::Array(arr.clone()));
            }
        }
        a.insert("after".into(), json!(after_s));
        let r = self.x86_call(driver, "app_launch", Value::Object(a)).await?;
        Ok(json!({
            "ok": !mcp_is_error(&r), "phone": phone, "bundle_id": bundle_id,
            "output": mcp_text(&r).trim(), "transport": "hub-mcp"
        }))
    }

    async fn x86_clipboard(
        &self,
        driver: &X86SimDriver,
        phone: &str,
        act: &str,
        text: &str,
    ) -> Result<Value, ApiError> {
        let a = if act == "set" {
            json!({ "phone": phone, "action": "set", "text": text })
        } else {
            json!({ "phone": phone, "action": "get" })
        };
        let r = self.x86_call(driver, "sim_pasteboard", a).await?;
        let out = mcp_text(&r).trim().to_string();
        if mcp_is_error(&r) {
            return Ok(json!({
                "ok": false, "phone": phone, "action": act, "error": out, "transport": "hub-mcp"
            }));
        }
        let resolved = if act == "get" {
            match try_json(&out) {
                Some(parsed) => parsed
                    .get("text")
                    .and_then(Value::as_str)
                    .map(String::from)
                    .unwrap_or(out),
                None => out,
            }
        } else {
            text.to_string()
        };
        Ok(json!({
            "ok": true, "phone": phone, "action": act, "text": resolved, "transport": "hub-mcp"
        }))
    }

    async fn x86_location(
        &self,
        driver: &X86SimDriver,
        phone: &str,
        action: &str,
        lat: Option<f64>,
        lon: Option<f64>,
    ) -> Result<Value, ApiError> {
        let mut a = Map::new();
        a.insert("phone".into(), json!(phone));
        a.insert("action".into(), json!(action));
        if let Some(v) = lat {
            a.insert("lat".into(), json!(v));
        }
        if let Some(v) = lon {
            a.insert("lon".into(), json!(v));
        }
        let r = self.x86_call(driver, "sim_location", Value::Object(a)).await?;
        let mut out = Map::new();
        out.insert("ok".into(), json!(!mcp_is_error(&r)));
        out.insert("phone".into(), json!(phone));
        out.insert("action".into(), json!(action));
        if let Some(v) = lat {
            out.insert("lat".into(), json!(v));
        }
        if let Some(v) = lon {
            out.insert("lon".into(), json!(v));
        }
        out.insert("output".into(), json!(mcp_text(&r).trim()));
        out.insert("transport".into(), json!("hub-mcp"));
        Ok(Value::Object(out))
    }

    async fn x86_apps(&self, driver: &X86SimDriver, phone: &str) -> Result<Value, ApiError> {
        let r = self.x86_call(driver, "app_list", json!({ "phone": phone })).await?;
        let out = mcp_text(&r).trim().to_string();
        if mcp_is_error(&r) {
            return Ok(json!({
                "ok": false, "phone": phone, "error": out, "apps": [], "transport": "hub-mcp"
            }));
        }
        let parsed = try_json(&out);
        let raw_text = parsed
            .as_ref()
            .and_then(|p| p.get("answer").and_then(Value::as_str))
            .unwrap_or(&out);
        static LINE_RE: OnceLock<regex::Regex> = OnceLock::new();
        let re = LINE_RE.get_or_init(|| regex::Regex::new(r"^(\S+)\s+(\S+)\s+(.*)$").expect("app line regex"));
        let mut apps = Vec::new();
        for line in raw_text.lines().map(str::trim).filter(|l| !l.is_empty()) {
            if let Some(c) = re.captures(line) {
                apps.push(json!({
                    "bundle_id": &c[1],
                    "kind": &c[2],
                    "name": c[3].trim(),
                }));
            } else {
                apps.push(json!({ "bundle_id": line }));
            }
        }
        let count = apps.len();
        Ok(json!({
            "ok": true, "phone": phone, "count": count, "apps": apps, "transport": "hub-mcp"
        }))
    }

    async fn x86_processes(&self, driver: &X86SimDriver, phone: &str) -> Result<Value, ApiError> {
        let r = self.x86_call(driver, "sim_processes", json!({ "phone": phone })).await?;
        let out = mcp_text(&r).trim().to_string();
        if mcp_is_error(&r) {
            return Ok(json!({
                "ok": false, "phone": phone, "error": out, "processes": [], "transport": "hub-mcp"
            }));
        }
        let parsed = try_json(&out);
        if let Some(arr) = parsed.as_ref().and_then(|p| p.get("processes")).and_then(Value::as_array) {
            let count = arr.len();
            return Ok(json!({
                "ok": true, "phone": phone, "count": count,
                "processes": arr, "transport": "hub-mcp"
            }));
        }
        static P_RE: OnceLock<regex::Regex> = OnceLock::new();
        let re = P_RE.get_or_init(|| regex::Regex::new(r"^\s*(\d+)\s+(\S+)(?:\s+(.*))?$").expect("proc regex"));
        let mut procs = Vec::new();
        for line in out.lines().filter(|l| !l.trim().is_empty()).skip(1) {
            if let Some(c) = re.captures(line) {
                procs.push(json!({
                    "pid": c[1].parse::<i64>().unwrap_or(0),
                    "name": &c[2],
                    "raw": line.trim(),
                }));
            } else {
                procs.push(json!({ "raw": line.trim() }));
            }
        }
        let count = procs.len();
        Ok(json!({
            "ok": true, "phone": phone, "count": count, "processes": procs, "transport": "hub-mcp"
        }))
    }

    async fn x86_logs(
        &self,
        driver: &X86SimDriver,
        phone: &str,
        bundle_id: &str,
        lines: i64,
        filter: &str,
    ) -> Result<Value, ApiError> {
        let effective_bundle = if bundle_id.is_empty() { "com.apple.Preferences" } else { bundle_id };
        let max_lines = lines.clamp(1, 200);
        let mut a = Map::new();
        a.insert("phone".into(), json!(phone));
        a.insert("bundle_id".into(), json!(effective_bundle));
        a.insert("lines".into(), json!(max_lines));
        if !filter.trim().is_empty() {
            a.insert("filter".into(), json!(filter));
        }
        let r = self.x86_call(driver, "app_logs", Value::Object(a)).await?;
        let out = mcp_text(&r).trim().to_string();
        if mcp_is_error(&r) {
            return Ok(json!({
                "ok": false, "phone": phone, "bundle_id": effective_bundle,
                "error": out, "transport": "hub-mcp"
            }));
        }
        let entries = parse_x86_logs_entries(&out, max_lines as usize);
        let count = entries.len();
        Ok(json!({
            "ok": true, "phone": phone, "bundle_id": effective_bundle,
            "count": count, "entries": entries, "transport": "hub-mcp"
        }))
    }

    async fn x86_network(
        &self,
        driver: &X86SimDriver,
        phone: &str,
        lines: i64,
        limit: Option<i64>,
        filter: &str,
    ) -> Result<Value, ApiError> {
        let lim = limit.unwrap_or(lines).clamp(1, 200);
        let mut a = Map::new();
        a.insert("phone".into(), json!(phone));
        a.insert("limit".into(), json!(lim));
        if !filter.trim().is_empty() {
            a.insert("filter".into(), json!(filter));
        }
        let r = self.x86_call(driver, "net_log", Value::Object(a)).await?;
        let out = mcp_text(&r).trim().to_string();
        if mcp_is_error(&r) {
            return Ok(json!({ "ok": false, "phone": phone, "error": out, "transport": "hub-mcp" }));
        }
        Ok(json!({
            "ok": true, "phone": phone, "limit": lim, "output": out, "transport": "hub-mcp"
        }))
    }

    async fn x86_saved(
        &self,
        driver: &X86SimDriver,
        phone: &str,
        action: &str,
        name: &str,
        new_phone: &str,
        replace: bool,
    ) -> Result<Value, ApiError> {
        let act = action.trim().to_lowercase();
        if !["list", "save", "restore", "delete"].contains(&act.as_str()) {
            return Err(ApiError::bad_request(
                "invalid_action",
                format!("invalid saved action: {action}"),
            ));
        }
        let mut a = Map::new();
        a.insert("action".into(), json!(act));
        if act == "save" || act == "restore" {
            a.insert("phone".into(), json!(phone));
        }
        if !name.is_empty() {
            a.insert("name".into(), json!(name));
        }
        if act == "restore" {
            a.insert(
                "new_phone".into(),
                json!(if new_phone.is_empty() { phone } else { new_phone }),
            );
            a.insert("replace".into(), json!(replace));
        }
        if act == "save" && replace {
            a.insert("replace".into(), json!(true));
        }
        let r = self.x86_call_timeout(driver, "sim_saved", Value::Object(a), 45_000).await?;
        let out = mcp_text(&r).trim().to_string();
        if mcp_is_error(&r) {
            return Ok(json!({
                "ok": false, "phone": phone, "action": act, "name": name,
                "error": out, "transport": "hub-mcp"
            }));
        }
        let data = try_json(&out).unwrap_or(Value::String(out));
        Ok(json!({
            "ok": true, "phone": phone, "action": act, "name": name,
            "data": data, "transport": "hub-mcp"
        }))
    }

    async fn x86_batch(
        &self,
        driver: &X86SimDriver,
        phone: &str,
        payload: &Value,
    ) -> Result<Value, ApiError> {
        let steps = payload.get("steps").and_then(Value::as_array).cloned().unwrap_or_default();
        if steps.is_empty() || steps.len() > 32 {
            return Err(ApiError::bad_request(
                "invalid_batch",
                "batch action requires steps array (1..32)",
            ));
        }
        let after = {
            let a = payload_str(payload, "after").trim();
            if a.is_empty() { "none".to_string() } else { a.to_string() }
        };
        let r = self
            .x86_call(driver, "batch", json!({ "phone": phone, "steps": steps, "after": after }))
            .await?;
        if mcp_is_error(&r) {
            return Err(ApiError::unavailable("x86sim_batch_failed", mcp_text(&r)));
        }
        Ok(json!({
            "ok": true, "phone": phone, "output": mcp_text(&r).trim(), "transport": "hub-mcp"
        }))
    }
}

// ---------------------------------------------------------------------------
// Desktop agent / SSH / Linux UI helpers
// ---------------------------------------------------------------------------

impl FleetInner {
    fn agent_headers_ok(&self) -> bool {
        !self.agent_token.is_empty()
    }

    async fn win_desktop_call(
        &self,
        slot: &str,
        t: &SlotTarget,
        method: &str,
        route: &str,
        body: Option<&Value>,
        timeout_ms: u64,
    ) -> Result<Value, String> {
        let SlotTarget::Windows { vmid, ssh_port, ssh_user, .. } = t else {
            return Err(format!("win_desktop_call on non-windows slot {slot}"));
        };
        let direct_port = 17700u16.saturating_add(*vmid);
        if !self.agent.is_cooling(slot) {
            let res = match body {
                Some(b) => self.agent.post_json(slot, direct_port, route, b, timeout_ms).await,
                None => self.agent.get_json(slot, direct_port, route, timeout_ms).await,
            };
            if let Ok((status, mut val)) = res {
                annotate_agent_response(&mut val, "win-agent-http", status);
                return Ok(val);
            }
        }
        let body_b64 = match body {
            Some(b) => b64_encode(serde_json::to_string(b).map_err(|e| e.to_string())?.as_bytes()),
            None => String::new(),
        };
        let mut parts: Vec<String> = Vec::new();
        parts.push(format!(
            "$req = [System.Net.HttpWebRequest]::Create(\"http://127.0.0.1:17777{route}\")"
        ));
        parts.push(format!("$req.Method = \"{method}\""));
        parts.push(format!("$req.Timeout = {}", timeout_ms.max(2000)));
        if self.agent_headers_ok() {
            let tok_lit = serde_json::to_string(&self.agent_token).unwrap_or_else(|_| "\"\"".into());
            parts.push(format!("$req.Headers.Add(\"X-Agent-Token\", {tok_lit})"));
        }
        if !body_b64.is_empty() {
            parts.push(format!(
                "$req.ContentType = \"application/json; charset=utf-8\"; $b = [Convert]::FromBase64String(\"{body_b64}\"); $req.ContentLength = $b.Length; $s = $req.GetRequestStream(); $s.Write($b, 0, $b.Length); $s.Close()"
            ));
        }
        parts.push("try { $resp = $req.GetResponse() } catch [System.Net.WebException] { if ($_.Exception.Response) { $resp = $_.Exception.Response } else { throw } }".into());
        parts.push("$ms = New-Object System.IO.MemoryStream; $resp.GetResponseStream().CopyTo($ms); $resp.Close()".into());
        parts.push("[Console]::Out.WriteLine(\"__WINAGENT_B64__\" + [Convert]::ToBase64String($ms.ToArray()))".into());
        let ps = parts.join("; ");
        let cmd = format!("powershell -NoProfile -Command {}", shell_quote(&ps));
        let (_code, stdout, _stderr) = ssh_exec(
            *ssh_port,
            ssh_user,
            &self.config.key_path,
            &cmd,
            timeout_ms.saturating_add(5000),
        )
        .await?;
        static RE: OnceLock<regex::Regex> = OnceLock::new();
        let re = RE.get_or_init(|| regex::Regex::new(r"__WINAGENT_B64__([A-Za-z0-9+/=]+)").expect("win b64 regex"));
        let m = re.captures(&stdout).ok_or_else(|| {
            format!(
                "Windows Session-1 Desktop Agent unreachable on {slot}: {}",
                stdout.trim().chars().take(200).collect::<String>()
            )
        })?;
        let raw = b64_decode(&m[1]).ok_or_else(|| "invalid win agent base64".to_string())?;
        let mut val: Value = serde_json::from_slice(&raw).unwrap_or_else(|_| json!({}));
        set_transport(&mut val, "win-agent-ssh");
        Ok(val)
    }

    async fn linux_desktop_call(
        &self,
        slot: &str,
        t: &SlotTarget,
        method: &str,
        route: &str,
        body: Option<&Value>,
        timeout_ms: u64,
    ) -> Option<Value> {
        let SlotTarget::Linux { vmid, .. } = t else { return None };
        let direct_port = 17700u16.saturating_add(*vmid);
        if self.agent.is_cooling(slot) {
            return None;
        }
        let res = match body {
            Some(b) => self.agent.post_json(slot, direct_port, route, b, timeout_ms).await,
            None => self.agent.get_json(slot, direct_port, route, timeout_ms).await,
        };
        match res {
            Ok((status, mut val)) => {
                annotate_agent_response(&mut val, "linux-agent-http", status);
                Some(val)
            }
            Err(_) => None,
        }
    }

    async fn linux_ui_call(
        &self,
        slot: &str,
        t: &SlotTarget,
        argv: &[String],
        timeout_ms: u64,
    ) -> Result<Value, String> {
        let SlotTarget::Linux { ssh_port, ssh_user, .. } = t else {
            return Err(format!("linux_ui_call on non-linux slot {slot}"));
        };
        let arg_str: Vec<String> = argv.iter().map(|a| shell_quote(a)).collect();
        let cmd = format!(
            "for bin in \"$HOME/.local/bin/vm-linux-ui.py\" /usr/local/bin/vm-linux-ui.py; do [ -x \"$bin\" ] && exec \"$bin\" {}; done; echo '{{\"ok\":false,\"error\":\"vm_linux_ui_not_found\"}}'",
            arg_str.join(" ")
        );
        let (_code, stdout, _stderr) =
            ssh_exec(*ssh_port, ssh_user, &self.config.key_path, &cmd, timeout_ms).await?;
        let txt = stdout.trim();
        let start = txt
            .find('{')
            .ok_or_else(|| format!("Linux UI helper failed on {slot}: {}", txt.chars().take(200).collect::<String>()))?;
        let mut parsed: Value = serde_json::from_str(&txt[start..]).map_err(|e| format!("Linux UI helper JSON: {e}"))?;
        set_transport(&mut parsed, "linux-ui-ssh");
        Ok(parsed)
    }

    async fn macos_desktop_call(
        &self,
        slot: &str,
        port: u16,
        host_ssh_port: u16,
        method: &str,
        route: &str,
        body: Option<&Value>,
        timeout_ms: u64,
    ) -> Result<Value, String> {
        if port == 0 {
            return Err(format!("no macOS agent port configured for {slot}"));
        }
        if !self.agent.is_cooling(slot) {
            let res = match body {
                Some(b) => self.agent.post_json(slot, port, route, b, timeout_ms).await,
                None => self.agent.get_json(slot, port, route, timeout_ms).await,
            };
            if let Ok((status, mut val)) = res {
                annotate_agent_response(&mut val, "macos-agent-http", status);
                return Ok(val);
            }
        }
        let ssh_port = if host_ssh_port > 0 { host_ssh_port } else { self.config.macos_host.ssh_port };
        let url = format!("http://127.0.0.1:{port}{route}");
        let secs = (timeout_ms.max(3000) + 999) / 1000;
        let tok_flag = if self.agent_token.is_empty() {
            String::new()
        } else {
            format!("-H {} ", shell_quote(&format!("X-Agent-Token: {}", self.agent_token)))
        };
        let cmd = match body {
            Some(b) => {
                let b64 = b64_encode(serde_json::to_string(b).map_err(|e| e.to_string())?.as_bytes());
                format!(
                    "printf '%s' {} | base64 -d | curl -sS --max-time {} -X {} {}-H 'Content-Type: application/json' --data-binary @- {}",
                    shell_quote(&b64),
                    secs.max(3),
                    method,
                    tok_flag,
                    shell_quote(&url)
                )
            }
            None => format!(
                "curl -sS --max-time {} -X {} {}{}",
                secs.max(3),
                method,
                tok_flag,
                shell_quote(&url)
            ),
        };
        let (_code, stdout, _stderr) =
            ssh_exec(ssh_port, "tiger", &self.config.key_path, &cmd, timeout_ms.saturating_add(3000)).await?;
        let txt = stdout.trim();
        let start = txt
            .find('{')
            .ok_or_else(|| format!("macOS Desktop Agent unreachable on {slot}:{port}"))?;
        let mut parsed: Value = serde_json::from_str(&txt[start..]).map_err(|e| format!("macOS agent JSON: {e}"))?;
        set_transport(&mut parsed, "macos-agent-ssh");
        Ok(parsed)
    }

    async fn qmp_mouse(
        &self,
        client: &PersistentQmpClient,
        x: f64,
        y: f64,
        width: f64,
        height: f64,
        click: bool,
        button: &str,
    ) -> Result<Value, String> {
        let nx = ((x / width.max(1.0)) * 32767.0).round().clamp(0.0, 32767.0) as i64;
        let ny = ((y / height.max(1.0)) * 32767.0).round().clamp(0.0, 32767.0) as i64;
        if !["left", "right", "middle"].contains(&button) {
            return Err(format!("invalid mouse button: {button}"));
        }
        client
            .execute(
                "input-send-event",
                Some(json!({
                    "events": [
                        { "type": "abs", "data": { "axis": "x", "value": nx } },
                        { "type": "abs", "data": { "axis": "y", "value": ny } }
                    ]
                })),
            )
            .await?;
        if click {
            client
                .execute(
                    "input-send-event",
                    Some(json!({ "events": [{ "type": "btn", "data": { "down": true, "button": button } }] })),
                )
                .await?;
            client
                .execute(
                    "input-send-event",
                    Some(json!({ "events": [{ "type": "btn", "data": { "down": false, "button": button } }] })),
                )
                .await?;
        }
        Ok(json!({ "ok": true, "x": x, "y": y, "click": click, "button": button }))
    }

    async fn android_run_shell(
        &self,
        slot: &str,
        serial: &str,
        cmd: &str,
        timeout_ms: u64,
    ) -> Result<Value, ApiError> {
        let shell = self.get_android_shell(slot, serial);
        match shell.exec(cmd, timeout_ms).await {
            Ok((code, stdout)) => Ok(json!({
                "ok": code == 0,
                "exitCode": code,
                "serial": serial,
                "stdout": stdout,
                "stderr": "",
                "transport": "persistent-adb"
            })),
            Err(e) => Err(ApiError::unavailable("adb_shell_failed", e)),
        }
    }
}

// ---------------------------------------------------------------------------
// Cross-platform core action dispatch
// ---------------------------------------------------------------------------

impl FleetInner {
    async fn core_x86sim(
        self: &Arc<Self>,
        slot: &str,
        t: &SlotTarget,
        payload: &Value,
        pkg_name: &str,
        x: Option<f64>,
        y: Option<f64>,
    ) -> Result<Value, ApiError> {
        let (driver, phone, is_macos, agent_port, host_ssh_port) = match t {
            SlotTarget::Ios { phone, .. } => (&self.ios_driver, phone.clone(), false, 0u16, 0u16),
            SlotTarget::MacOs { phone, agent_port, host_ssh_port, .. } => {
                (&self.macos_driver, phone.clone(), true, *agent_port, *host_ssh_port)
            }
            _ => return Err(ApiError::bad_request("unsupported_platform", format!("unsupported platform for {slot}"))),
        };
        let action = payload_str(payload, "action");
        let subaction = payload_str(payload, "subaction");
        let mode = payload_str(payload, "mode");
        let after = payload_str(payload, "after");
        let button = {
            let b = payload_str(payload, "button");
            if b.is_empty() { "left" } else { b }
        };
        let last_vp = self.current_viewport_opt(slot);
        let default_w = if is_macos { 1280.0 } else { last_vp.as_ref().map(|v| v.width as f64).unwrap_or(402.0) };
        let default_h = if is_macos { 800.0 } else { last_vp.as_ref().map(|v| v.height as f64).unwrap_or(874.0) };
        let pw = payload_f64(payload, "width").unwrap_or(default_w);
        let ph = payload_f64(payload, "height").unwrap_or(default_h);

        match action {
            "checkpoint" => {
                let cp_sub = {
                    let s = if !subaction.is_empty() { subaction } else if !mode.is_empty() { mode } else { "list" };
                    s.to_lowercase()
                };
                if cp_sub == "restore" {
                    self.last_snapshot_elements.lock().unwrap_or_else(|e| e.into_inner()).remove(slot);
                    self.agent.mark_ok(slot);
                }
                let name = payload_str(payload, "name");
                let new_phone = payload_str(payload, "new_phone");
                let replace = payload.get("replace").and_then(Value::as_bool) != Some(false);
                self.x86_saved(driver, &phone, &cp_sub, name, new_phone, replace).await
            }
            "snapshot" => {
                let compact = payload.get("compact").and_then(Value::as_bool) != Some(false);
                let ocr = payload.get("ocr").and_then(Value::as_bool) == Some(true);
                if is_macos {
                    let snap_fut = driver.snapshot(&phone, compact, ocr);
                    let win_fut = self.macos_desktop_call(slot, agent_port, host_ssh_port, "GET", "/windows", None, 10_000);
                    let (snap_res, win_res) = tokio::join!(snap_fut, win_fut);
                    let mut snap = snap_res.map_err(|e| ApiError::unavailable("snapshot_failed", e))?;
                    let windows: Vec<Value> = win_res
                        .ok()
                        .and_then(|v| v.get("windows").and_then(Value::as_array).cloned())
                        .unwrap_or_default();
                    let front_win = windows
                        .iter()
                        .find(|w| w.get("layer").and_then(Value::as_i64) == Some(0) && w.get("owner").and_then(Value::as_str).map(|s| !s.is_empty()).unwrap_or(false))
                        .or_else(|| windows.first())
                        .cloned();
                    let fg_val = if let Some(fw) = front_win {
                        let owner = fw.get("owner").cloned().unwrap_or(json!(""));
                        let pid = fw.get("pid").cloned().unwrap_or(json!(0));
                        let title = fw
                            .get("name")
                            .cloned()
                            .filter(|v| v.as_str().map(|s| !s.is_empty()).unwrap_or(false))
                            .unwrap_or(owner.clone());
                        Some(json!({
                            "ok": true, "platform": "macos", "app": owner, "pid": pid,
                            "title": title, "method": "cgwindowlist"
                        }))
                    } else {
                        self.macos_desktop_call(slot, agent_port, host_ssh_port, "GET", "/foreground", None, 10_000)
                            .await
                            .ok()
                    };
                    let mut win_els: Vec<Value> = Vec::new();
                    let mut tagged: Vec<Value> = Vec::new();
                    for (i, w) in windows.iter().enumerate() {
                        let owner = w.get("owner").cloned().unwrap_or(json!(""));
                        let wname = w.get("name").and_then(Value::as_str).unwrap_or("");
                        let owner_s = owner.as_str().unwrap_or("");
                        let label = if wname.is_empty() { owner_s.to_string() } else { format!("{owner_s}: {wname}") };
                        let mut el = Map::new();
                        el.insert("ref".into(), json!(format!("@w{}", i + 1)));
                        el.insert("role".into(), json!("window"));
                        el.insert("name".into(), json!(label));
                        if let Some(v) = w.get("owner") { el.insert("owner".into(), v.clone()); }
                        if let Some(v) = w.get("pid") { el.insert("pid".into(), v.clone()); }
                        for k in ["x", "y", "w", "h", "cx", "cy"] {
                            if let Some(v) = w.get(k) { el.insert(k.into(), v.clone()); }
                        }
                        win_els.push(Value::Object(el));
                        let mut tw = w.as_object().cloned().unwrap_or_default();
                        tw.insert("ref".into(), json!(format!("@w{}", i + 1)));
                        tagged.push(Value::Object(tw));
                    }
                    let mut ocr_els: Vec<Value> = snap
                        .get("elements")
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default();
                    let max_opt = payload_f64(payload, "max").map(|m| (m.trunc() as usize).clamp(5, 200));
                    if let Some(mx) = max_opt {
                        let ocr_budget = mx.saturating_sub(win_els.len().min(mx));
                        ocr_els.truncate(ocr_budget);
                    }
                    let mut combined: Vec<Value> = ocr_els;
                    combined.extend(win_els.iter().cloned());
                    if let Some(mx) = max_opt {
                        combined.truncate(mx);
                    }
                    let combined_len = combined.len();
                    let merged_snapshot: String = combined
                        .iter()
                        .map(|el| {
                            format!(
                                "{} [{}] \"{}\" ({},{})",
                                el.get("ref").and_then(Value::as_str).unwrap_or(""),
                                el.get("role").and_then(Value::as_str).unwrap_or("element"),
                                el.get("name").and_then(Value::as_str).unwrap_or(""),
                                el.get("cx").and_then(as_f64_value).unwrap_or(0.0).round() as i64,
                                el.get("cy").and_then(as_f64_value).unwrap_or(0.0).round() as i64
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("\n");
                    if let Some(obj) = snap.as_object_mut() {
                        obj.insert("count".into(), json!(combined_len));
                        obj.insert("elements".into(), Value::Array(combined));
                        obj.insert("snapshot".into(), json!(merged_snapshot));
                        if let Some(fg) = fg_val {
                            obj.insert("foreground".into(), fg);
                        }
                        if !tagged.is_empty() {
                            let wc = tagged.len();
                            obj.insert("windows".into(), Value::Array(tagged));
                            obj.insert("window_count".into(), json!(wc));
                        }
                    }
                    Ok(snap)
                } else {
                    let mut snap = driver
                        .snapshot(&phone, compact, ocr)
                        .await
                        .map_err(|e| ApiError::unavailable("snapshot_failed", e))?;
                    if let Some(mx) = payload_f64(payload, "max").map(|m| (m.trunc() as usize).clamp(5, 200)) {
                        if let Some(obj) = snap.as_object_mut() {
                            if let Some(arr) = obj.get_mut("elements").and_then(Value::as_array_mut) {
                                arr.truncate(mx);
                                let c = arr.len();
                                obj.insert("count".into(), json!(c));
                            }
                        }
                    }
                    if let Some(vp_val) = snap.get("viewport").cloned() {
                        if let Ok(vp) = serde_json::from_value::<Viewport>(vp_val) {
                            if vp.width > 0 && vp.height > 0 {
                                self.last_viewport.lock().unwrap_or_else(|e| e.into_inner()).insert(slot.to_string(), vp);
                            }
                        }
                    }
                    Ok(snap)
                }
            }
            "foreground" => {
                if !is_macos {
                    let include_procs = payload
                        .get("include_processes")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let snap = driver.snapshot(&phone, true, false).await.ok();
                    let proc_count = if include_procs {
                        Some(
                            self.x86_processes(driver, &phone)
                                .await
                                .ok()
                                .and_then(|p| p.get("processes").and_then(Value::as_array).map(|a| a.len()))
                                .unwrap_or(0),
                        )
                    } else {
                        None
                    };
                    if let Some(snap) = &snap {
                        if let Some(vp_val) = snap.get("viewport").cloned() {
                            if let Ok(vp) = serde_json::from_value::<Viewport>(vp_val) {
                                if vp.width > 0 && vp.height > 0 {
                                    self.last_viewport.lock().unwrap_or_else(|e| e.into_inner()).insert(slot.to_string(), vp);
                                }
                            }
                        }
                    }
                    let snap_text = snap.as_ref().and_then(|s| s.get("snapshot")).and_then(Value::as_str).unwrap_or("");
                    let first_line = snap_text.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("").to_string();
                    let mut out = Map::new();
                    out.insert("ok".into(), json!(true));
                    out.insert("platform".into(), json!("ios"));
                    out.insert("phone".into(), json!(phone));
                    if let Some(fb) = snap.as_ref().and_then(|s| s.get("front_bundle_id")).and_then(Value::as_str) {
                        if !fb.is_empty() {
                            out.insert("bundle_id".into(), json!(fb));
                            out.insert("app".into(), json!(fb));
                        }
                    }
                    if let Some(vp) = snap.as_ref().and_then(|s| s.get("viewport")) {
                        out.insert("viewport".into(), vp.clone());
                    }
                    out.insert("header".into(), json!(first_line));
                    if let Some(pc) = proc_count {
                        out.insert("process_count".into(), json!(pc));
                    }
                    out.insert(
                        "transport".into(),
                        json!(snap.as_ref().and_then(|s| s.get("transport")).and_then(Value::as_str).unwrap_or("hub-mcp")),
                    );
                    Ok(Value::Object(out))
                } else {
                    if let Ok(fg) = self
                        .macos_desktop_call(slot, agent_port, host_ssh_port, "GET", "/foreground", None, 10_000)
                        .await
                    {
                        if fg.get("ok").and_then(Value::as_bool) == Some(true) {
                            return Ok(fg);
                        }
                    }
                    let procs = self.x86_processes(driver, &phone).await?;
                    let procs_arr = procs.get("processes").and_then(Value::as_array).cloned().unwrap_or_default();
                    let apps: Vec<Value> = procs_arr
                        .into_iter()
                        .filter(|p| {
                            let hay = format!(
                                "{} {}",
                                p.get("name").and_then(Value::as_str).unwrap_or(""),
                                p.get("path").and_then(Value::as_str).unwrap_or("")
                            )
                            .to_lowercase();
                            hay.contains(".app/")
                                || hay.contains("finder")
                                || hay.contains("dock")
                                || hay.contains("safari")
                                || hay.contains("terminal")
                                || hay.contains("textedit")
                                || hay.contains("system settings")
                                || hay.contains("oge-native")
                        })
                        .take(20)
                        .collect();
                    Ok(json!({
                        "ok": true, "platform": "macos", "phone": phone, "apps": apps,
                        "limitation": "foreground_window_inferred_from_processes_on_retail_macos",
                        "transport": procs.get("transport").cloned().unwrap_or(json!("hub-mcp"))
                    }))
                }
            }
            "tap" => {
                if !is_macos {
                    if !payload_str(payload, "target").trim().is_empty() {
                        return self.x86_tap(driver, &phone, payload_str(payload, "target"), after).await;
                    }
                }
                if let (Some(x), Some(y)) = (x, y) {
                    if !is_macos {
                        return self
                            .x86_tap(driver, &phone, &format!("{},{}", x.round() as i64, y.round() as i64), after)
                            .await;
                    }
                    return self
                        .x86_pointer(driver, &phone, Some(x), Some(y), None, None, pw, ph, "click", button, None)
                        .await;
                }
                Err(ApiError::bad_request("invalid_action", "tap requires target or x,y"))
            }
            "click" => self
                .x86_pointer(driver, &phone, x, y, None, None, pw, ph, "click", button, None)
                .await,
            "double_click" => self
                .x86_pointer(driver, &phone, x, y, None, None, pw, ph, "double-click", button, None)
                .await,
            "right_click" => self
                .x86_pointer(driver, &phone, x, y, None, None, pw, ph, "right-click", "right", None)
                .await,
            "drag" => {
                let steps = payload_f64(payload, "steps");
                let x2 = payload_f64(payload, "x2");
                let y2 = payload_f64(payload, "y2");
                self.x86_pointer(driver, &phone, x, y, x2, y2, pw, ph, "drag", button, steps).await
            }
            "swipe" => {
                let x2 = payload_f64(payload, "x2");
                let y2 = payload_f64(payload, "y2");
                self.x86_swipe(driver, &phone, payload, x, y, x2, y2, after).await
            }
            "scroll" => self.x86_scroll(driver, &phone, payload, x, y, pw, ph, after).await,
            "type" => {
                let text = payload_str(payload, "text");
                if is_macos && text.chars().any(|c| !(c.is_ascii_graphic() || matches!(c, ' ' | '\n' | '\t' | '\r'))) {
                    let prev = self
                        .macos_desktop_call(slot, agent_port, host_ssh_port, "GET", "/clipboard", None, 10_000)
                        .await
                        .ok();
                    if let Ok(set_r) = self
                        .macos_desktop_call(
                            slot,
                            agent_port,
                            host_ssh_port,
                            "POST",
                            "/clipboard",
                            Some(&json!({ "text": text })),
                            10_000,
                        )
                        .await
                    {
                        if set_r.get("ok").and_then(Value::as_bool) == Some(true) {
                            let _ = self.x86_hotkey(driver, &phone, None, "cmd+v", "none").await;
                            let prev_ok = prev.as_ref().and_then(|p| p.get("ok")).and_then(Value::as_bool) == Some(true);
                            if prev_ok {
                                if let Some(prev_text) = prev.as_ref().and_then(|p| p.get("text")).and_then(Value::as_str) {
                                    tokio::time::sleep(Duration::from_millis(40)).await;
                                    let _ = self
                                        .macos_desktop_call(
                                            slot,
                                            agent_port,
                                            host_ssh_port,
                                            "POST",
                                            "/clipboard",
                                            Some(&json!({ "text": prev_text })),
                                            10_000,
                                        )
                                        .await;
                                }
                            }
                            return Ok(json!({
                                "ok": true, "phone": phone, "method": "macos-agent-paste",
                                "length": text.chars().count(), "clipboard_restored": prev_ok,
                                "transport": set_r.get("transport").cloned().unwrap_or(json!("macos-agent"))
                            }));
                        }
                    }
                }
                self.x86_type(driver, &phone, text).await
            }
            "key" => self.x86_send_key(driver, &phone, payload_str(payload, "key"), after).await,
            "hotkey" => {
                self.x86_hotkey(driver, &phone, payload.get("keys"), payload_str(payload, "key"), after)
                    .await
            }
            "button" => {
                let name = {
                    let n = payload_str(payload, "name");
                    if !n.is_empty() { n } else { payload_str(payload, "key") }
                };
                self.x86_button(driver, &phone, name, payload_f64(payload, "ms")).await
            }
            "launch" => {
                let url = payload_str(payload, "url");
                if is_macos {
                    let app = payload_str(payload, "app");
                    let bid = {
                        let b = payload_str(payload, "bundle_id");
                        if !b.is_empty() { b } else { payload_str(payload, "bundleId") }
                    };
                    let body = json!({
                        "app": app,
                        "bundle_id": if bid.is_empty() { payload_str(payload, "package") } else { bid },
                        "url": url
                    });
                    if let Ok(r) = self
                        .macos_desktop_call(slot, agent_port, host_ssh_port, "POST", "/launch", Some(&body), 10_000)
                        .await
                    {
                        if r.get("ok").and_then(Value::as_bool) == Some(true) {
                            return Ok(r);
                        }
                    }
                }
                self.x86_launch(driver, &phone, pkg_name, url, payload.get("args"), after).await
            }
            "clipboard" => {
                let c_act = resolve_clipboard_op(subaction, mode, payload);
                let text = payload_str(payload, "text");
                if is_macos {
                    if let Ok(r) = if c_act == "set" {
                        self.macos_desktop_call(
                            slot,
                            agent_port,
                            host_ssh_port,
                            "POST",
                            "/clipboard",
                            Some(&json!({ "text": text })),
                            10_000,
                        )
                        .await
                    } else {
                        self.macos_desktop_call(slot, agent_port, host_ssh_port, "GET", "/clipboard", None, 10_000)
                            .await
                    } {
                        return Ok(r);
                    }
                }
                self.x86_clipboard(driver, &phone, &c_act, text).await
            }
            "location" => {
                let loc_act = if !subaction.is_empty() { subaction } else { "set" };
                let lat = payload_f64(payload, "lat");
                let lon = payload_f64(payload, "lon");
                self.x86_location(driver, &phone, loc_act, lat, lon).await
            }
            "logs" => {
                let filter = payload_str(payload, "filter").trim();
                let requested = payload_limit_usize(payload, 200).unwrap_or(50) as i64;
                let fetch_lines = if filter.is_empty() { requested } else { requested.max(100) };
                if is_macos {
                    if let Ok(r) = self
                        .macos_desktop_call(
                            slot,
                            agent_port,
                            host_ssh_port,
                            "GET",
                            &format!("/logs?lines={}", fetch_lines.clamp(1, 100)),
                            None,
                            10_000,
                        )
                        .await
                    {
                        return Ok(r);
                    }
                }
                let bundle = if !pkg_name.is_empty() {
                    pkg_name.to_string()
                } else {
                    driver
                        .snapshot(&phone, true, false)
                        .await
                        .ok()
                        .and_then(|snap| {
                            snap.get("front_bundle_id")
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(String::from)
                        })
                        .unwrap_or_else(|| "com.apple.Preferences".to_string())
                };
                self.x86_logs(driver, &phone, &bundle, if filter.is_empty() { requested } else { 200 }, filter).await
            }
            "processes" => {
                if is_macos {
                    if let Ok(p) = self
                        .macos_desktop_call(slot, agent_port, host_ssh_port, "GET", "/processes", None, 10_000)
                        .await
                    {
                        if p.get("ok").and_then(Value::as_bool) == Some(true) {
                            return Ok(p);
                        }
                    }
                }
                self.x86_processes(driver, &phone).await
            }
            "apps" => {
                if is_macos {
                    if let Ok(r) = self
                        .macos_desktop_call(slot, agent_port, host_ssh_port, "GET", "/apps", None, 10_000)
                        .await
                    {
                        return Ok(r);
                    }
                }
                self.x86_apps(driver, &phone).await
            }
            "network" => {
                if is_macos {
                    if let Ok(r) = self
                        .macos_desktop_call(slot, agent_port, host_ssh_port, "GET", "/network", None, 10_000)
                        .await
                    {
                        return Ok(r);
                    }
                }
                let filter = payload_str(payload, "filter").trim();
                let requested = payload_limit_usize(payload, 200).unwrap_or(50) as i64;
                let fetch_lines = if filter.is_empty() { requested } else { 200 };
                self.x86_network(driver, &phone, fetch_lines, None, filter).await
            }
            "exec" if is_macos => {
                let command = payload_str(payload, "command");
                let mut r = self
                    .macos_desktop_call(
                        slot,
                        agent_port,
                        host_ssh_port,
                        "POST",
                        "/exec",
                        Some(&json!({ "command": command })),
                        15_000,
                    )
                    .await
                    .map_err(|e| ApiError::unavailable("macos_agent_unreachable", e))?;
                if let Some(obj) = r.as_object_mut() {
                    let exit_code = obj
                        .get("exitCode")
                        .and_then(Value::as_i64)
                        .or_else(|| obj.get("exit_code").and_then(Value::as_i64))
                        .unwrap_or_else(|| {
                            if obj.get("ok").and_then(Value::as_bool) == Some(true) { 0 } else { 1 }
                        });
                    obj.insert("exitCode".into(), json!(exit_code));
                    if !obj.contains_key("stderr") {
                        obj.insert("stderr".into(), json!(""));
                    }
                }
                Ok(r)
            }
            "batch" => self.x86_batch(driver, &phone, payload).await,
            other => Err(ApiError::bad_request(
                "invalid_action",
                format!("unsupported x86sim action: {other}"),
            )),
        }
    }
}

impl FleetInner {
    async fn core_windows(
        self: &Arc<Self>,
        slot: &str,
        t: &SlotTarget,
        payload: &Value,
        pkg_name: &str,
        x: Option<f64>,
        y: Option<f64>,
    ) -> Result<Value, ApiError> {
        let SlotTarget::Windows { ssh_port, ssh_user, qmp_sock, .. } = t else {
            return Err(ApiError::bad_request("unsupported_platform", format!("unsupported platform for {slot}")));
        };
        let action = payload_str(payload, "action");
        let subaction = payload_str(payload, "subaction");
        let mode = payload_str(payload, "mode");
        let button = {
            let b = payload_str(payload, "button");
            if b.is_empty() { "left" } else { b }
        };
        let call = |m: &'static str, r: String, b: Option<Value>, to: u64| {
            let t2 = t.clone();
            let slot_s = slot.to_string();
            async move {
                self.win_desktop_call(&slot_s, &t2, m, &r, b.as_ref(), to)
                    .await
                    .map_err(|e| ApiError::unavailable("win_agent_unreachable", e))
            }
        };
        match action {
            "checkpoint" => self.desktop_checkpoint(slot, t, payload).await,
            "exec" => {
                let command = payload_str(payload, "command");
                let (code, stdout, stderr) =
                    ssh_exec(*ssh_port, ssh_user, &self.config.key_path, command, 20_000)
                        .await
                        .map_err(|e| ApiError::unavailable("ssh_exec_failed", e))?;
                Ok(json!({
                    "ok": code == 0, "exitCode": code, "stdout": stdout, "stderr": stderr,
                    "transport": "ssh"
                }))
            }
            "snapshot" => {
                let max = payload_f64(payload, "max").unwrap_or(80.0).trunc() as i64;
                let max = max.clamp(5, 200);
                call("GET", format!("/snapshot?max={max}"), None, 12_000).await
            }
            "foreground" => call("GET", "/foreground".into(), None, 12_000).await,
            "logs" => {
                let filter = payload_str(payload, "filter").trim();
                let requested = payload_limit_usize(payload, 100).unwrap_or(20) as i64;
                let ln = (if filter.is_empty() { requested } else { 100 }).clamp(1, 100);
                call("GET", format!("/logs?lines={ln}"), None, 12_000).await
            }
            "apps" => {
                if let Ok(r) = self.win_desktop_call(slot, t, "GET", "/apps", None, 12_000).await {
                    if r.get("ok").and_then(Value::as_bool) == Some(true)
                        && r.get("apps").map(Value::is_array).unwrap_or(false)
                    {
                        return Ok(r);
                    }
                }
                call("GET", "/processes".into(), None, 12_000).await
            }
            "processes" => call("GET", "/processes".into(), None, 12_000).await,
            "clipboard" => {
                let c_act = resolve_clipboard_op(subaction, mode, payload);
                if c_act == "set" {
                    call("POST", "/clipboard".into(), Some(json!({ "text": payload_str(payload, "text") })), 12_000).await
                } else {
                    call("GET", "/clipboard".into(), None, 12_000).await
                }
            }
            "launch" => {
                let app = {
                    let a = payload_str(payload, "app");
                    if !a.is_empty() { a.to_string() } else { pkg_name.to_string() }
                };
                let args = match payload.get("args") {
                    Some(Value::Array(arr)) => arr.iter().map(|v| v.as_str().unwrap_or("").to_string()).collect::<Vec<_>>().join(" "),
                    Some(Value::String(s)) => s.clone(),
                    _ => String::new(),
                };
                call(
                    "POST",
                    "/launch".into(),
                    Some(json!({ "app": app, "url": payload_str(payload, "url"), "args": args })),
                    12_000,
                )
                .await
            }
            "tap" | "click" => {
                let xv = x.ok_or_else(|| ApiError::bad_request("invalid_action", "tap requires target or x,y"))?;
                let yv = y.ok_or_else(|| ApiError::bad_request("invalid_action", "tap requires target or x,y"))?;
                let body = json!({ "action": "click", "x": xv, "y": yv, "button": button });
                match self.win_desktop_call(slot, t, "POST", "/input", Some(&body), 12_000).await {
                    Ok(v) => Ok(v),
                    Err(_) => {
                        let qmp = self.get_qmp_client(slot, qmp_sock);
                        let w = payload_f64(payload, "width").unwrap_or(1920.0);
                        let h = payload_f64(payload, "height").unwrap_or(1080.0);
                        self.qmp_mouse(&qmp, xv, yv, w, h, true, button)
                            .await
                            .map_err(|e| ApiError::unavailable("qmp_mouse_failed", e))
                    }
                }
            }
            "double_click" => {
                let xv = x.unwrap_or(0.0);
                let yv = y.unwrap_or(0.0);
                call("POST", "/input".into(), Some(json!({ "action": "double_click", "x": xv, "y": yv, "button": button })), 12_000).await
            }
            "right_click" => {
                let xv = x.unwrap_or(0.0);
                let yv = y.unwrap_or(0.0);
                call("POST", "/input".into(), Some(json!({ "action": "right_click", "x": xv, "y": yv, "button": "right" })), 12_000).await
            }
            "drag" => {
                let x1 = payload_f64(payload, "x1").or(x).unwrap_or(0.0);
                let y1 = payload_f64(payload, "y1").or(y).unwrap_or(0.0);
                let x2 = payload_f64(payload, "x2").unwrap_or(0.0);
                let y2 = payload_f64(payload, "y2").unwrap_or(0.0);
                let steps = payload_f64(payload, "steps").unwrap_or(10.0);
                call(
                    "POST",
                    "/input".into(),
                    Some(json!({ "action": "drag", "x": x1, "y": y1, "x2": x2, "y2": y2, "button": button, "steps": steps })),
                    12_000,
                )
                .await
            }
            "swipe" => {
                let x2 = payload_f64(payload, "x2");
                let y2 = payload_f64(payload, "y2");
                if x2.is_some() && y2.is_some() {
                    let x1 = payload_f64(payload, "x1").or(x).unwrap_or(0.0);
                    let y1 = payload_f64(payload, "y1").or(y).unwrap_or(0.0);
                    let steps = payload_f64(payload, "steps").unwrap_or(10.0);
                    call(
                        "POST",
                        "/input".into(),
                        Some(json!({ "action": "drag", "x": x1, "y": y1, "x2": x2, "y2": y2, "button": button, "steps": steps })),
                        12_000,
                    )
                    .await
                } else {
                    self.win_scroll_call(slot, t, payload, x, y).await
                }
            }
            "scroll" => self.win_scroll_call(slot, t, payload, x, y).await,
            "type" => call("POST", "/input".into(), Some(json!({ "action": "type", "text": payload_str(payload, "text") })), 12_000).await,
            "key" => {
                let key = payload_str(payload, "key");
                match self
                    .win_desktop_call(slot, t, "POST", "/input", Some(&json!({ "action": "key", "key": key })), 12_000)
                    .await
                {
                    Ok(v) => Ok(v),
                    Err(_) => {
                        let qmp = self.get_qmp_client(slot, qmp_sock);
                        let r = qmp
                            .send_key(key)
                            .await
                            .map_err(|e| ApiError::unavailable("qmp_key_failed", e))?;
                        Ok(r)
                    }
                }
            }
            "hotkey" => {
                let keys = match payload.get("keys") {
                    Some(Value::Array(arr)) => arr.iter().filter_map(Value::as_str).collect::<Vec<_>>().join("+"),
                    Some(Value::String(s)) => s.clone(),
                    _ => payload_str(payload, "key").to_string(),
                };
                call("POST", "/input".into(), Some(json!({ "action": "hotkey", "keys": keys })), 12_000).await
            }
            "button" => {
                let b = {
                    let raw = {
                        let n = payload_str(payload, "name");
                        if !n.is_empty() { n } else { payload_str(payload, "key") }
                    };
                    let t2 = raw.trim().to_lowercase();
                    if t2.is_empty() { "home".to_string() } else { t2 }
                };
                if b == "home" {
                    call("POST", "/input".into(), Some(json!({ "action": "hotkey", "keys": "win+d" })), 12_000).await
                } else if b == "back" {
                    call("POST", "/input".into(), Some(json!({ "action": "hotkey", "keys": "alt+left" })), 12_000).await
                } else {
                    call("POST", "/input".into(), Some(json!({ "action": "key", "key": "win" })), 12_000).await
                }
            }
            "network" => {
                if let Ok(r) = self.win_desktop_call(slot, t, "GET", "/network", None, 12_000).await {
                    if r.get("ok").and_then(Value::as_bool) == Some(true)
                        && r.get("connections").map(Value::is_array).unwrap_or(false)
                    {
                        return Ok(r);
                    }
                }
                let cmd = "(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Select-Object -First 25 LocalAddress,LocalPort,RemoteAddress,RemotePort) | ConvertTo-Json -Compress";
                let r = self.exec_command(slot, t, cmd).await?;
                let conns = r.get("stdout").and_then(Value::as_str).unwrap_or("").trim().to_string();
                Ok(json!({
                    "ok": true, "platform": "windows", "connections": conns,
                    "transport": r.get("transport").cloned().unwrap_or(json!("ssh"))
                }))
            }
            other => Err(ApiError::bad_request(
                "invalid_action",
                format!("unsupported windows VM action: {other}"),
            )),
        }
    }

    async fn win_scroll_call(
        &self,
        slot: &str,
        t: &SlotTarget,
        payload: &Value,
        x: Option<f64>,
        y: Option<f64>,
    ) -> Result<Value, ApiError> {
        let dir = {
            let d = payload_str(payload, "direction").trim().to_lowercase();
            if d.is_empty() { "down".to_string() } else { d }
        };
        let amount = payload_f64(payload, "amount").unwrap_or(3.0);
        let mut body = Map::new();
        body.insert("action".into(), json!("scroll"));
        body.insert("x".into(), json!(x.unwrap_or(960.0)));
        body.insert("y".into(), json!(y.unwrap_or(540.0)));
        body.insert("direction".into(), json!(dir));
        body.insert("amount".into(), json!(amount));
        if let Some(dy) = payload_f64(payload, "dy") {
            body.insert("dy".into(), json!(dy));
        }
        self.win_desktop_call(slot, t, "POST", "/input", Some(&Value::Object(body)), 12_000)
            .await
            .map_err(|e| ApiError::unavailable("win_agent_unreachable", e))
    }

    async fn core_linux(
        self: &Arc<Self>,
        slot: &str,
        t: &SlotTarget,
        payload: &Value,
        pkg_name: &str,
        x: Option<f64>,
        y: Option<f64>,
    ) -> Result<Value, ApiError> {
        let SlotTarget::Linux { ssh_port, ssh_user, qmp_sock, .. } = t else {
            return Err(ApiError::bad_request("unsupported_platform", format!("unsupported platform for {slot}")));
        };
        let action = payload_str(payload, "action");
        let subaction = payload_str(payload, "subaction");
        let mode = payload_str(payload, "mode");
        let button = {
            let b = payload_str(payload, "button");
            if b.is_empty() { "left" } else { b }
        };
        let ui = |argv: Vec<String>| {
            let t2 = t.clone();
            let slot_s = slot.to_string();
            async move {
                self.linux_ui_call(&slot_s, &t2, &argv, 12_000)
                    .await
                    .map_err(|e| ApiError::unavailable("linux_ui_failed", e))
            }
        };
        match action {
            "checkpoint" => self.desktop_checkpoint(slot, t, payload).await,
            "exec" => {
                let command = payload_str(payload, "command");
                if let Some(r) = self
                    .linux_desktop_call(slot, t, "POST", "/exec", Some(&json!({ "command": command })), 25_000)
                    .await
                {
                    return Ok(r);
                }
                let (code, stdout, stderr) =
                    ssh_exec(*ssh_port, ssh_user, &self.config.key_path, command, 20_000)
                        .await
                        .map_err(|e| ApiError::unavailable("ssh_exec_failed", e))?;
                Ok(json!({
                    "ok": code == 0, "exitCode": code, "stdout": stdout, "stderr": stderr,
                    "transport": "ssh"
                }))
            }
            "snapshot" => {
                let mx = (payload_f64(payload, "max").unwrap_or(80.0).trunc() as i64).clamp(5, 200);
                if let Some(snap) = self
                    .linux_desktop_call(slot, t, "GET", &format!("/snapshot?max={mx}"), None, 12_000)
                    .await
                {
                    return Ok(snap);
                }
                ui(vec!["snapshot".into(), "--max".into(), mx.to_string()]).await
            }
            "foreground" => {
                if let Some(fg) = self.linux_desktop_call(slot, t, "GET", "/foreground", None, 12_000).await {
                    return Ok(fg);
                }
                ui(vec!["foreground".into()]).await
            }
            "logs" => {
                let filter = payload_str(payload, "filter").trim();
                let requested = payload_limit_usize(payload, 100).unwrap_or(25) as i64;
                let ln = (if filter.is_empty() { requested } else { 100 }).clamp(1, 100);
                if let Some(r) = self
                    .linux_desktop_call(slot, t, "GET", &format!("/logs?lines={ln}"), None, 12_000)
                    .await
                {
                    return Ok(r);
                }
                ui(vec!["logs".into(), "--lines".into(), ln.to_string()]).await
            }
            "apps" => {
                if let Some(r) = self.linux_desktop_call(slot, t, "GET", "/apps", None, 12_000).await {
                    if r.get("ok").and_then(Value::as_bool) == Some(true)
                        && r.get("apps").map(Value::is_array).unwrap_or(false)
                    {
                        return Ok(r);
                    }
                }
                if let Some(r) = self.linux_desktop_call(slot, t, "GET", "/processes", None, 12_000).await {
                    return Ok(r);
                }
                ui(vec!["apps".into()]).await
            }
            "processes" => {
                if let Some(r) = self.linux_desktop_call(slot, t, "GET", "/processes", None, 12_000).await {
                    return Ok(r);
                }
                ui(vec!["processes".into()]).await
            }
            "clipboard" => {
                let c_act = resolve_clipboard_op(subaction, mode, payload);
                let text = payload_str(payload, "text");
                if c_act == "set" {
                    if let Some(r) = self
                        .linux_desktop_call(slot, t, "POST", "/clipboard", Some(&json!({ "text": text })), 12_000)
                        .await
                    {
                        return Ok(r);
                    }
                    let b64 = b64_encode(text.as_bytes());
                    ui(vec!["clipboard-set".into(), "--text-b64".into(), b64]).await
                } else {
                    if let Some(r) = self.linux_desktop_call(slot, t, "GET", "/clipboard", None, 12_000).await {
                        return Ok(r);
                    }
                    ui(vec!["clipboard-get".into()]).await
                }
            }
            "launch" => {
                let app = {
                    let a = payload_str(payload, "app");
                    if !a.is_empty() { a.to_string() } else { pkg_name.to_string() }
                };
                let url = payload_str(payload, "url");
                let args_arr: Vec<Value> = match payload.get("args") {
                    Some(Value::Array(arr)) => arr.iter().map(|v| json!(v.as_str().unwrap_or(""))).collect(),
                    _ => Vec::new(),
                };
                if let Some(r) = self
                    .linux_desktop_call(
                        slot,
                        t,
                        "POST",
                        "/launch",
                        Some(&json!({ "app": app, "url": url, "args": args_arr })),
                        12_000,
                    )
                    .await
                {
                    return Ok(r);
                }
                let mut largs = vec!["launch".to_string()];
                if !url.is_empty() {
                    largs.push("--url".into());
                    largs.push(url.to_string());
                } else if !app.is_empty() {
                    largs.push("--app".into());
                    largs.push(app);
                }
                if let Some(Value::Array(arr)) = payload.get("args") {
                    for a in arr {
                        largs.push(a.as_str().unwrap_or("").to_string());
                    }
                }
                ui(largs).await
            }
            "tap" | "click" => {
                let xv = x.ok_or_else(|| ApiError::bad_request("invalid_action", "tap requires target or x,y"))?;
                let yv = y.ok_or_else(|| ApiError::bad_request("invalid_action", "tap requires target or x,y"))?;
                let xi = xv.round() as i64;
                let yi = yv.round() as i64;
                let body = json!({ "action": "click", "x": xi, "y": yi, "button": button, "count": 1 });
                if let Some(direct) = self.linux_desktop_call(slot, t, "POST", "/input", Some(&body), 12_000).await {
                    return Ok(direct);
                }
                match ui(vec![
                    "click".into(),
                    "--x".into(),
                    xi.to_string(),
                    "--y".into(),
                    yi.to_string(),
                    "--button".into(),
                    button.to_string(),
                    "--count".into(),
                    "1".into(),
                ])
                .await
                {
                    Ok(v) => Ok(v),
                    Err(_) => {
                        let qmp = self.get_qmp_client(slot, qmp_sock);
                        let w = payload_f64(payload, "width").unwrap_or(1920.0);
                        let h = payload_f64(payload, "height").unwrap_or(1080.0);
                        self.qmp_mouse(&qmp, xv, yv, w, h, true, button)
                            .await
                            .map_err(|e| ApiError::unavailable("qmp_mouse_failed", e))
                    }
                }
            }
            "double_click" => {
                let xi = x.unwrap_or(0.0).round() as i64;
                let yi = y.unwrap_or(0.0).round() as i64;
                if let Some(direct) = self
                    .linux_desktop_call(
                        slot,
                        t,
                        "POST",
                        "/input",
                        Some(&json!({ "action": "double_click", "x": xi, "y": yi, "button": button, "count": 2 })),
                        12_000,
                    )
                    .await
                {
                    return Ok(direct);
                }
                ui(vec![
                    "click".into(),
                    "--x".into(),
                    xi.to_string(),
                    "--y".into(),
                    yi.to_string(),
                    "--button".into(),
                    button.to_string(),
                    "--count".into(),
                    "2".into(),
                ])
                .await
            }
            "right_click" => {
                let xi = x.unwrap_or(0.0).round() as i64;
                let yi = y.unwrap_or(0.0).round() as i64;
                if let Some(direct) = self
                    .linux_desktop_call(
                        slot,
                        t,
                        "POST",
                        "/input",
                        Some(&json!({ "action": "right_click", "x": xi, "y": yi, "button": "right", "count": 1 })),
                        12_000,
                    )
                    .await
                {
                    return Ok(direct);
                }
                ui(vec![
                    "click".into(),
                    "--x".into(),
                    xi.to_string(),
                    "--y".into(),
                    yi.to_string(),
                    "--button".into(),
                    "right".into(),
                    "--count".into(),
                    "1".into(),
                ])
                .await
            }
            "drag" => {
                let dx1 = payload_f64(payload, "x1").or(x).unwrap_or(0.0).round() as i64;
                let dy1 = payload_f64(payload, "y1").or(y).unwrap_or(0.0).round() as i64;
                let dx2 = payload_f64(payload, "x2").unwrap_or(0.0).round() as i64;
                let dy2 = payload_f64(payload, "y2").unwrap_or(0.0).round() as i64;
                let steps = (payload_f64(payload, "steps").unwrap_or(10.0).trunc() as i64).clamp(2, 30);
                if let Some(direct) = self
                    .linux_desktop_call(
                        slot,
                        t,
                        "POST",
                        "/input",
                        Some(&json!({ "action": "drag", "x": dx1, "y": dy1, "x2": dx2, "y2": dy2, "button": button, "steps": steps })),
                        12_000,
                    )
                    .await
                {
                    return Ok(direct);
                }
                ui(vec![
                    "drag".into(),
                    "--x".into(),
                    dx1.to_string(),
                    "--y".into(),
                    dy1.to_string(),
                    "--x2".into(),
                    dx2.to_string(),
                    "--y2".into(),
                    dy2.to_string(),
                    "--steps".into(),
                    steps.to_string(),
                ])
                .await
            }
            "swipe" => {
                let x2 = payload_f64(payload, "x2");
                let y2 = payload_f64(payload, "y2");
                if x2.is_some() && y2.is_some() {
                    let dx1 = payload_f64(payload, "x1").or(x).unwrap_or(0.0).round() as i64;
                    let dy1 = payload_f64(payload, "y1").or(y).unwrap_or(0.0).round() as i64;
                    let dx2 = x2.unwrap().round() as i64;
                    let dy2 = y2.unwrap().round() as i64;
                    let steps = (payload_f64(payload, "steps").unwrap_or(10.0).trunc() as i64).clamp(2, 30);
                    if let Some(direct) = self
                        .linux_desktop_call(
                            slot,
                            t,
                            "POST",
                            "/input",
                            Some(&json!({ "action": "drag", "x": dx1, "y": dy1, "x2": dx2, "y2": dy2, "button": button, "steps": steps })),
                            12_000,
                        )
                        .await
                    {
                        return Ok(direct);
                    }
                    return ui(vec![
                        "drag".into(),
                        "--x".into(),
                        dx1.to_string(),
                        "--y".into(),
                        dy1.to_string(),
                        "--x2".into(),
                        dx2.to_string(),
                        "--y2".into(),
                        dy2.to_string(),
                        "--steps".into(),
                        steps.to_string(),
                    ])
                    .await;
                }
                self.linux_scroll_call(slot, t, payload, x, y).await
            }
            "scroll" => self.linux_scroll_call(slot, t, payload, x, y).await,
            "type" => {
                let text = payload_str(payload, "text");
                if let Some(direct) = self
                    .linux_desktop_call(slot, t, "POST", "/input", Some(&json!({ "action": "type", "text": text })), 12_000)
                    .await
                {
                    return Ok(direct);
                }
                let b64 = b64_encode(text.as_bytes());
                ui(vec!["type".into(), "--text-b64".into(), b64]).await
            }
            "key" => {
                let key = payload_str(payload, "key");
                if let Some(direct) = self
                    .linux_desktop_call(slot, t, "POST", "/input", Some(&json!({ "action": "key", "key": key })), 12_000)
                    .await
                {
                    return Ok(direct);
                }
                if let Ok(v) = ui(vec!["key".into(), "--key".into(), key.to_string()]).await {
                    return Ok(v);
                }
                let qmp = self.get_qmp_client(slot, qmp_sock);
                qmp.send_key(key).await.map_err(|e| ApiError::unavailable("qmp_key_failed", e))
            }
            "hotkey" => {
                let combo = match payload.get("keys") {
                    Some(Value::Array(arr)) => arr.iter().filter_map(Value::as_str).collect::<Vec<_>>().join("+"),
                    Some(Value::String(s)) => s.clone(),
                    _ => payload_str(payload, "key").to_string(),
                };
                if let Some(direct) = self
                    .linux_desktop_call(
                        slot,
                        t,
                        "POST",
                        "/input",
                        Some(&json!({ "action": "hotkey", "keys": combo })),
                        12_000,
                    )
                    .await
                {
                    return Ok(direct);
                }
                ui(vec!["hotkey".into(), "--keys".into(), combo]).await
            }
            "button" => {
                let b = {
                    let raw = {
                        let n = payload_str(payload, "name");
                        if !n.is_empty() { n } else { payload_str(payload, "key") }
                    };
                    let t2 = raw.trim().to_lowercase();
                    if t2.is_empty() { "home".to_string() } else { t2 }
                };
                if b == "home" {
                    if let Some(direct) = self
                        .linux_desktop_call(slot, t, "POST", "/input", Some(&json!({ "action": "hotkey", "keys": "ctrl+alt+d" })), 12_000)
                        .await
                    {
                        return Ok(direct);
                    }
                    return ui(vec!["hotkey".into(), "--keys".into(), "ctrl+alt+d".into()]).await;
                }
                if b == "back" {
                    if let Some(direct) = self
                        .linux_desktop_call(slot, t, "POST", "/input", Some(&json!({ "action": "hotkey", "keys": "alt+left" })), 12_000)
                        .await
                    {
                        return Ok(direct);
                    }
                    return ui(vec!["hotkey".into(), "--keys".into(), "alt+left".into()]).await;
                }
                if let Some(direct) = self
                    .linux_desktop_call(slot, t, "POST", "/input", Some(&json!({ "action": "key", "key": "super" })), 12_000)
                    .await
                {
                    return Ok(direct);
                }
                ui(vec!["key".into(), "--key".into(), "super".into()]).await
            }
            "network" => {
                if let Some(r) = self.linux_desktop_call(slot, t, "GET", "/network", None, 12_000).await {
                    if r.get("ok").and_then(Value::as_bool) == Some(true)
                        && r.get("connections").map(Value::is_array).unwrap_or(false)
                    {
                        return Ok(r);
                    }
                }
                let r = self
                    .exec_command(slot, t, "ss -Htan | head -n 40")
                    .await?;
                let conns = r.get("stdout").and_then(Value::as_str).unwrap_or("").trim().to_string();
                Ok(json!({
                    "ok": true, "platform": "linux", "connections": conns,
                    "transport": r.get("transport").cloned().unwrap_or(json!("ssh"))
                }))
            }
            other => Err(ApiError::bad_request(
                "invalid_action",
                format!("unsupported linux VM action: {other}"),
            )),
        }
    }

    async fn linux_scroll_call(
        &self,
        slot: &str,
        t: &SlotTarget,
        payload: &Value,
        x: Option<f64>,
        y: Option<f64>,
    ) -> Result<Value, ApiError> {
        let sx = x.map(|v| v.round() as i64).unwrap_or(-1);
        let sy = y.map(|v| v.round() as i64).unwrap_or(-1);
        let sdir = {
            let d = payload_str(payload, "direction").trim().to_lowercase();
            if d.is_empty() { "down".to_string() } else { d }
        };
        let samt = (payload_f64(payload, "amount").unwrap_or(3.0).trunc() as i64).clamp(1, 30);
        if let Some(direct) = self
            .linux_desktop_call(
                slot,
                t,
                "POST",
                "/input",
                Some(&json!({ "action": "scroll", "x": sx, "y": sy, "direction": sdir, "amount": samt })),
                12_000,
            )
            .await
        {
            return Ok(direct);
        }
        let t2 = t.clone();
        self.linux_ui_call(
            slot,
            &t2,
            &[
                "scroll".into(),
                "--x".into(),
                sx.to_string(),
                "--y".into(),
                sy.to_string(),
                "--direction".into(),
                sdir,
                "--amount".into(),
                samt.to_string(),
            ],
            12_000,
        )
        .await
        .map_err(|e| ApiError::unavailable("linux_ui_failed", e))
    }
}

impl FleetInner {
    async fn core_android(
        self: &Arc<Self>,
        slot: &str,
        t: &SlotTarget,
        payload: &Value,
        pkg_name: &str,
        x: Option<f64>,
        y: Option<f64>,
    ) -> Result<Value, ApiError> {
        let SlotTarget::Android { serial, grpc_port, .. } = t else {
            return Err(ApiError::bad_request("unsupported_platform", format!("unsupported platform for {slot}")));
        };
        let action = payload_str(payload, "action");
        let subaction = payload_str(payload, "subaction");
        let mode = payload_str(payload, "mode");
        let grpc = self.get_android_grpc(slot, *grpc_port);
        let transport = "android-grpc";

        match action {
            "checkpoint" => {
                let act = {
                    let s = if !subaction.is_empty() { subaction } else if !mode.is_empty() { mode } else { "list" };
                    s.to_lowercase()
                };
                match act.as_str() {
                    "list" => {
                        let cps = grpc
                            .list_snapshots()
                            .await
                            .map_err(|e| ApiError::unavailable("android_grpc_failed", e))?;
                        Ok(json!({
                            "ok": true, "platform": "android", "serial": serial,
                            "checkpoints": cps, "transport": transport
                        }))
                    }
                    "save" => {
                        let raw_name = payload_str(payload, "name");
                        let name = raw_name.trim();
                        if !is_valid_checkpoint_name(name) {
                            return Err(ApiError::bad_request(
                                "invalid_checkpoint_name",
                                format!("invalid checkpoint name: {raw_name}"),
                            ));
                        }
                        grpc.save_snapshot(name)
                            .await
                            .map_err(|e| ApiError::unavailable("android_grpc_failed", e))?;
                        Ok(json!({
                            "ok": true, "platform": "android", "serial": serial,
                            "action": "save", "name": name, "transport": transport
                        }))
                    }
                    "restore" => {
                        let raw_name = payload_str(payload, "name");
                        let name = raw_name.trim();
                        if !is_valid_checkpoint_name(name) {
                            return Err(ApiError::bad_request(
                                "invalid_checkpoint_name",
                                format!("invalid checkpoint name: {raw_name}"),
                            ));
                        }
                        let shell = self.android_shell_pool.lock().unwrap_or_else(|e| e.into_inner()).remove(slot);
                        if let Some(sh) = shell {
                            sh.stop().await;
                        }
                        self.last_snapshot_elements.lock().unwrap_or_else(|e| e.into_inner()).remove(slot);
                        grpc.load_snapshot(name)
                            .await
                            .map_err(|e| ApiError::unavailable("android_grpc_failed", e))?;
                        Ok(json!({
                            "ok": true, "platform": "android", "serial": serial,
                            "action": "restore", "name": name, "transport": transport
                        }))
                    }
                    "delete" => {
                        let raw_name = payload_str(payload, "name");
                        let name = raw_name.trim();
                        if !is_valid_checkpoint_name(name) {
                            return Err(ApiError::bad_request(
                                "invalid_checkpoint_name",
                                format!("invalid checkpoint name: {raw_name}"),
                            ));
                        }
                        grpc.delete_snapshot(name)
                            .await
                            .map_err(|e| ApiError::unavailable("android_grpc_failed", e))?;
                        Ok(json!({
                            "ok": true, "platform": "android", "serial": serial,
                            "action": "delete", "name": name, "transport": transport
                        }))
                    }
                    _ => Err(ApiError::bad_request(
                        "invalid_action",
                        format!("invalid checkpoint subaction: {subaction}"),
                    )),
                }
            }
            "exec" => {
                let command = payload_str(payload, "command");
                self.android_run_shell(slot, serial, command, 20_000).await
            }
            "snapshot" => {
                let max = (payload_f64(payload, "max").unwrap_or(60.0).trunc() as usize).clamp(5, 200);
                let shell = self.get_android_shell(slot, serial);
                match shell.dump_ui_hierarchy_with_transport(max).await {
                    Ok((elements, _xml, transport)) => {
                        let count = elements.len();
                        let table = format_element_table(&elements);
                        Ok(json!({
                            "ok": true, "platform": "android", "serial": serial,
                            "count": count,
                            "elements": serde_json::to_value(&elements).unwrap_or(json!([])),
                            "snapshot": table, "transport": transport
                        }))
                    }
                    Err(e) => Err(ApiError::unavailable("ui_hierarchy_failed", e)),
                }
            }
            "foreground" => {
                let r = self
                    .android_run_shell(
                        slot,
                        serial,
                        "dumpsys activity activities | grep -E 'mResumedActivity|topResumedActivity' | head -n 5",
                        8000,
                    )
                    .await?;
                let stdout = r.get("stdout").and_then(Value::as_str).unwrap_or("");
                let (package, component) = parse_resumed_activity(stdout);
                let activity = component.split_once('/').map(|(_, a)| a.to_string()).unwrap_or_default();
                Ok(json!({
                    "ok": true, "platform": "android", "serial": serial,
                    "package": package, "activity": activity, "component": component,
                    "raw": stdout.trim(), "transport": r.get("transport").cloned().unwrap_or(json!("persistent-adb"))
                }))
            }
            "logs" => {
                let filter = payload_str(payload, "filter").trim();
                let lines = payload_limit_usize(payload, 200).unwrap_or(50);
                let fetch_lines = if filter.is_empty() { lines } else { lines.max(200) };
                let log_cmd = format!("logcat -d -v time -t {fetch_lines}");
                let crash_cmd = "logcat -d -b main,system,crash,events -v time -t 200";
                let (log_res, crash_res) = tokio::join!(
                    self.android_run_shell(slot, serial, &log_cmd, 6000),
                    self.android_run_shell(slot, serial, crash_cmd, 6000),
                );
                let log_val = log_res?;
                let crash_val = crash_res?;
                let log_out = log_val.get("stdout").and_then(Value::as_str).unwrap_or("");
                let crash_out = crash_val.get("stdout").and_then(Value::as_str).unwrap_or("");
                let entries = parse_android_logcat_entries(log_out, fetch_lines);
                let (crashes, anrs, _events) = scan_crashes_and_anrs(crash_out);
                let count = entries.len();
                Ok(json!({
                    "ok": true, "platform": "android", "serial": serial,
                    "crashes": crashes, "anrs": anrs, "entries": entries, "count": count,
                    "transport": "persistent-adb"
                }))
            }
            "processes" => {
                let r = self
                    .android_run_shell(slot, serial, "ps -A -o PID,RSS,NAME", 8000)
                    .await?;
                let stdout = r.get("stdout").and_then(Value::as_str).unwrap_or("");
                let mut rows: Vec<(f64, Value)> = Vec::new();
                for line in stdout.lines().skip(1) {
                    let l = line.trim();
                    if l.is_empty() {
                        continue;
                    }
                    let p: Vec<&str> = l.split_whitespace().collect();
                    if p.len() >= 3 {
                        let pid = p[0].parse::<i64>().unwrap_or(0);
                        let mem_kb = p[1].parse::<f64>().unwrap_or(0.0);
                        let name = p[2..].join(" ");
                        // Skip zero-RSS kernel threads ([kthreadd], [kworker/...]) so user-space apps aren't crowded out.
                        if mem_kb <= 0.0 && name.starts_with('[') && name.ends_with(']') {
                            continue;
                        }
                        rows.push((
                            mem_kb,
                            json!({
                                "pid": pid,
                                "mem_mb": (mem_kb / 1024.0).round() as i64,
                                "name": name
                            }),
                        ));
                    } else {
                        rows.push((-1.0, json!({ "raw": l })));
                    }
                }
                rows.sort_by(|a, b| b.0.total_cmp(&a.0));
                let procs: Vec<Value> = rows.into_iter().take(200).map(|(_, v)| v).collect();
                let count = procs.len();
                Ok(json!({
                    "ok": true, "platform": "android", "serial": serial,
                    "count": count, "processes": procs,
                    "transport": r.get("transport").cloned().unwrap_or(json!("persistent-adb"))
                }))
            }
            "apps" => {
                let scope_raw = payload_str(payload, "scope").trim();
                let scope = match scope_raw {
                    "system" => "system",
                    "all" => "all",
                    _ => {
                        if scope_raw.is_empty() { "all" } else { "third-party" }
                    }
                };
                let flag = match scope {
                    "system" => "-s",
                    "all" => "",
                    _ => "-3",
                };
                let cmd = if flag.is_empty() {
                    "pm list packages".to_string()
                } else {
                    format!("pm list packages {flag}")
                };
                let r = self.android_run_shell(slot, serial, &cmd, 8000).await?;
                let stdout = r.get("stdout").and_then(Value::as_str).unwrap_or("");
                let mut packages: Vec<String> = stdout
                    .lines()
                    .map(|l| l.trim().trim_start_matches("package:").to_string())
                    .filter(|p| is_safe_pkg_name(p))
                    .collect();
                packages.sort();
                let count = packages.len();
                Ok(json!({
                    "ok": true, "platform": "android", "serial": serial,
                    "scope": scope, "count": count, "packages": packages,
                    "transport": r.get("transport").cloned().unwrap_or(json!("persistent-adb"))
                }))
            }
            "network" => {
                let r = self
                    .android_run_shell(slot, serial, "ip addr show wlan0; dumpsys connectivity | head -n 20", 8000)
                    .await?;
                let output = r.get("stdout").and_then(Value::as_str).unwrap_or("").trim().to_string();
                Ok(json!({
                    "ok": true, "platform": "android", "serial": serial,
                    "output": output, "transport": r.get("transport").cloned().unwrap_or(json!("persistent-adb"))
                }))
            }
            "tap" | "click" => {
                let xv = x.ok_or_else(|| ApiError::bad_request("invalid_action", "tap requires target or x,y"))?;
                let yv = y.ok_or_else(|| ApiError::bad_request("invalid_action", "tap requires target or x,y"))?;
                let xi = xv.round() as i32;
                let yi = yv.round() as i32;
                android_grpc_tap(&grpc, xi, yi)
                    .await
                    .map_err(|e| ApiError::unavailable("android_grpc_failed", e))?;
                Ok(json!({
                    "ok": true, "serial": serial, "x": xv, "y": yv, "transport": transport
                }))
            }
            "double_click" => {
                let xv = x.ok_or_else(|| ApiError::bad_request("invalid_action", "double_click requires x,y"))?;
                let yv = y.ok_or_else(|| ApiError::bad_request("invalid_action", "double_click requires x,y"))?;
                let xi = xv.round() as i32;
                let yi = yv.round() as i32;
                android_grpc_tap(&grpc, xi, yi)
                    .await
                    .map_err(|e| ApiError::unavailable("android_grpc_failed", e))?;
                tokio::time::sleep(Duration::from_millis(80)).await;
                android_grpc_tap(&grpc, xi, yi)
                    .await
                    .map_err(|e| ApiError::unavailable("android_grpc_failed", e))?;
                Ok(json!({
                    "ok": true, "serial": serial, "action": "double_click",
                    "x": xv, "y": yv, "transport": transport
                }))
            }
            "right_click" => {
                let xv = x.unwrap_or(0.0);
                let yv = y.unwrap_or(0.0);
                let xi = xv.round() as i32;
                let yi = yv.round() as i32;
                android_grpc_long_press(&grpc, xi, yi)
                    .await
                    .map_err(|e| ApiError::unavailable("android_grpc_failed", e))?;
                Ok(json!({
                    "ok": true, "serial": serial, "action": "long_press",
                    "x": xv, "y": yv, "transport": transport
                }))
            }
            "drag" => {
                let x1 = payload_f64(payload, "x1").or(x).unwrap_or(0.0).round() as i32;
                let y1 = payload_f64(payload, "y1").or(y).unwrap_or(0.0).round() as i32;
                let x2 = payload_f64(payload, "x2").unwrap_or(0.0).round() as i32;
                let y2 = payload_f64(payload, "y2").unwrap_or(0.0).round() as i32;
                let steps = (payload_f64(payload, "steps").unwrap_or(12.0).trunc() as i32).clamp(2, 30);
                android_grpc_drag(&grpc, x1, y1, x2, y2, steps)
                    .await
                    .map_err(|e| ApiError::unavailable("android_grpc_failed", e))?;
                Ok(json!({
                    "ok": true, "serial": serial, "action": "drag", "transport": transport
                }))
            }
            "swipe" | "scroll" => {
                let mut sx1 = payload_f64(payload, "x1").or(x);
                let mut sy1 = payload_f64(payload, "y1").or(y);
                let mut sx2 = payload_f64(payload, "x2");
                let mut sy2 = payload_f64(payload, "y2");
                if sx1.is_none() || sy1.is_none() || sx2.is_none() || sy2.is_none() {
                    let dir = {
                        let d = payload_str(payload, "direction").trim().to_lowercase();
                        if d.is_empty() { "up".to_string() } else { d }
                    };
                    if dir == "up" || (action == "scroll" && dir == "down") {
                        sx1 = Some(270.0);
                        sy1 = Some(720.0);
                        sx2 = Some(270.0);
                        sy2 = Some(240.0);
                    } else if dir == "down" || (action == "scroll" && dir == "up") {
                        sx1 = Some(270.0);
                        sy1 = Some(240.0);
                        sx2 = Some(270.0);
                        sy2 = Some(720.0);
                    } else if dir == "left" {
                        sx1 = Some(440.0);
                        sy1 = Some(480.0);
                        sx2 = Some(100.0);
                        sy2 = Some(480.0);
                    } else {
                        sx1 = Some(100.0);
                        sy1 = Some(480.0);
                        sx2 = Some(440.0);
                        sy2 = Some(480.0);
                    }
                }
                let (x1, y1, x2, y2) = (sx1.unwrap(), sy1.unwrap(), sx2.unwrap(), sy2.unwrap());
                let steps = (payload_f64(payload, "steps").unwrap_or(8.0).trunc() as i32).clamp(2, 24);
                android_grpc_swipe(&grpc, x1.round() as i32, y1.round() as i32, x2.round() as i32, y2.round() as i32, steps)
                    .await
                    .map_err(|e| ApiError::unavailable("android_grpc_failed", e))?;
                Ok(json!({
                    "ok": true, "serial": serial, "action": action,
                    "x1": x1, "y1": y1, "x2": x2, "y2": y2, "transport": transport
                }))
            }
            "key" => {
                let key = payload_str(payload, "key");
                grpc.send_key(key, 2)
                    .await
                    .map_err(|e| ApiError::unavailable("android_grpc_failed", e))?;
                Ok(json!({
                    "ok": true, "serial": serial, "key": key, "transport": transport
                }))
            }
            "button" => {
                let raw_name = {
                    let n = payload_str(payload, "name");
                    if !n.is_empty() { n.to_string() } else { payload_str(payload, "key").to_string() }
                };
                let base = if raw_name.is_empty() { "home".to_string() } else { raw_name.clone() };
                let lower = base.trim().to_lowercase();
                let mapped = android_button_map()
                    .get(lower.as_str())
                    .copied()
                    .map(String::from)
                    .unwrap_or(base);
                grpc.send_key(&mapped, 2)
                    .await
                    .map_err(|e| ApiError::unavailable("android_grpc_failed", e))?;
                Ok(json!({
                    "ok": true, "serial": serial, "button": mapped, "transport": transport
                }))
            }
            "hotkey" => {
                let raw_combo = match payload.get("keys") {
                    Some(Value::Array(arr)) => arr.iter().filter_map(Value::as_str).collect::<Vec<_>>().join("+"),
                    Some(Value::String(s)) => s.clone(),
                    _ => payload_str(payload, "key").to_string(),
                };
                let raw_combo = raw_combo.trim().to_string();
                let mapped = android_button_map().get(raw_combo.to_lowercase().as_str()).copied();
                let Some(mapped) = mapped else {
                    let supported: Vec<&str> = {
                        let mut v: Vec<&str> = android_button_map().keys().copied().collect();
                        v.sort();
                        v
                    };
                    return Err(ApiError::bad_request(
                        "unsupported_hotkey",
                        format!(
                            "unsupported android hotkey: {raw_combo} (supported: {})",
                            supported.join(", ")
                        ),
                    ));
                };
                grpc.send_key(mapped, 2)
                    .await
                    .map_err(|e| ApiError::unavailable("android_grpc_failed", e))?;
                Ok(json!({
                    "ok": true, "serial": serial, "key": mapped, "transport": transport
                }))
            }
            "type" => {
                let text = payload_str(payload, "text");
                if !text.is_empty() {
                    let mut done = false;
                    if grpc.set_clipboard(text).await.is_ok() {
                        tokio::time::sleep(Duration::from_millis(60)).await;
                        for attempt in 0..3 {
                            if let Ok(r) = self.android_run_shell(slot, serial, "input keyevent 279", 20_000).await {
                                if r.get("ok").and_then(Value::as_bool) == Some(true) {
                                    done = true;
                                    break;
                                }
                            }
                            tokio::time::sleep(Duration::from_millis(220 * (attempt + 1))).await;
                        }
                        if !done && grpc.send_key("Paste", 2).await.is_ok() {
                            done = true;
                        }
                    }
                    let is_printable_ascii = text.chars().all(|c| (0x20..=0x7e).contains(&(c as u32)));
                    if !done && is_printable_ascii && text.len() <= 24 {
                        if grpc.send_text(text).await.is_ok() {
                            done = true;
                        }
                    }
                    if !done {
                        let _ = self
                            .android_run_shell(
                                slot,
                                serial,
                                &format!("input text {}", shell_quote(text)),
                                15_000,
                            )
                            .await;
                    }
                }
                Ok(json!({
                    "ok": true, "serial": serial, "typed": true, "transport": transport
                }))
            }
            "launch" => {
                let url = payload_str(payload, "url");
                if !url.is_empty() {
                    let cmd = format!("am start -a android.intent.action.VIEW -d {}", shell_quote(url));
                    let r = self.android_run_shell(slot, serial, &cmd, 15_000).await?;
                    return Ok(json!({
                        "ok": r.get("ok").cloned().unwrap_or(json!(true)),
                        "serial": serial, "url": url,
                        "exitCode": r.get("exitCode").cloned().unwrap_or(json!(0)),
                        "stdout": r.get("stdout").cloned().unwrap_or(json!("")),
                        "stderr": r.get("stderr").cloned().unwrap_or(json!("")),
                        "transport": r.get("transport").cloned().unwrap_or(json!("persistent-adb"))
                    }));
                }
                let pkg = pkg_name.trim();
                if !is_safe_pkg_name(pkg) {
                    return Err(ApiError::bad_request("invalid_package", "invalid package name"));
                }
                let quoted = shell_quote(pkg);
                let cmd = format!(
                    "__c=$(cmd package resolve-activity --brief -c android.intent.category.LAUNCHER {quoted} 2>/dev/null | tail -n 1 | tr -d '\\r'); case \"$__c\" in *[!A-Za-z0-9._/\\$]*|*/*/*|/*|*/) echo \"__MS_UNRESOLVED__\";; */*) am start -n \"$__c\" 2>&1;; *) echo \"__MS_UNRESOLVED__\";; esac"
                );
                let r = self.android_run_shell(slot, serial, &cmd, 20_000).await?;
                let out = format!(
                    "{}\n{}",
                    r.get("stdout").and_then(Value::as_str).unwrap_or(""),
                    r.get("stderr").and_then(Value::as_str).unwrap_or("")
                );
                if !out.contains("__MS_UNRESOLVED__") {
                    let err_activity = out.contains("Error type ") || out.contains("does not exist");
                    if r.get("ok").and_then(Value::as_bool) == Some(false) || err_activity {
                        return Err(ApiError::new(500, "launch_failed", format!("launch_failed: unable to launch {pkg}")));
                    }
                    return Ok(json!({
                        "ok": true, "serial": serial, "package": pkg,
                        "exitCode": r.get("exitCode").cloned().unwrap_or(json!(0)),
                        "stdout": r.get("stdout").cloned().unwrap_or(json!("")),
                        "stderr": r.get("stderr").cloned().unwrap_or(json!("")),
                        "transport": r.get("transport").cloned().unwrap_or(json!("persistent-adb"))
                    }));
                }
                let mcmd = format!("monkey -p {} -c android.intent.category.LAUNCHER 1 2>&1", shell_quote(pkg));
                let mr = self.android_run_shell(slot, serial, &mcmd, 15_000).await?;
                let mout = format!(
                    "{}\n{}",
                    mr.get("stdout").and_then(Value::as_str).unwrap_or(""),
                    mr.get("stderr").and_then(Value::as_str).unwrap_or("")
                );
                if mout.to_lowercase().contains("no activities found")
                    || mout.to_lowercase().contains("unknown package")
                    || mout.to_lowercase().contains("monkey aborted")
                {
                    return Err(ApiError::not_found(
                        "app_not_installed",
                        format!("app_not_installed: package {pkg} is not installed or has no launchable activity"),
                    ));
                }
                if mr.get("ok").and_then(Value::as_bool) == Some(false) {
                    return Err(ApiError::new(500, "launch_failed", format!("launch_failed: unable to launch {pkg}")));
                }
                Ok(json!({
                    "ok": true, "serial": serial, "package": pkg,
                    "exitCode": mr.get("exitCode").cloned().unwrap_or(json!(0)),
                    "stdout": mr.get("stdout").cloned().unwrap_or(json!("")),
                    "stderr": mr.get("stderr").cloned().unwrap_or(json!("")),
                    "transport": mr.get("transport").cloned().unwrap_or(json!("persistent-adb"))
                }))
            }
            "clipboard" => {
                let c_act = resolve_clipboard_op(subaction, mode, payload);
                if c_act == "set" {
                    let text = payload_str(payload, "text");
                    grpc.set_clipboard(text)
                        .await
                        .map_err(|e| ApiError::unavailable("android_grpc_failed", e))?;
                    Ok(json!({
                        "ok": true, "serial": serial, "action": "set",
                        "length": text.chars().count(), "transport": transport
                    }))
                } else {
                    let got = grpc
                        .get_clipboard()
                        .await
                        .map_err(|e| ApiError::unavailable("android_grpc_failed", e))?;
                    Ok(json!({
                        "ok": true, "serial": serial, "action": "get",
                        "text": got, "transport": transport
                    }))
                }
            }
            "location" => {
                let lat = payload_f64(payload, "lat");
                let lon = payload_f64(payload, "lon");
                let (Some(lat), Some(lon)) = (lat, lon) else {
                    return Err(ApiError::bad_request("invalid_action", "location requires numeric lat and lon"));
                };
                grpc.set_gps(lat, lon)
                    .await
                    .map_err(|e| ApiError::unavailable("android_grpc_failed", e))?;
                Ok(json!({
                    "ok": true, "serial": serial, "lat": lat, "lon": lon, "transport": transport
                }))
            }
            other => Err(ApiError::bad_request(
                "invalid_action",
                format!("unsupported android vm action: {other}"),
            )),
        }
    }

    async fn exec_command(&self, slot: &str, t: &SlotTarget, command: &str) -> Result<Value, ApiError> {
        match t {
            SlotTarget::Windows { ssh_port, ssh_user, .. } => {
                let (code, stdout, stderr) =
                    ssh_exec(*ssh_port, ssh_user, &self.config.key_path, command, 20_000)
                        .await
                        .map_err(|e| ApiError::unavailable("ssh_exec_failed", e))?;
                Ok(json!({
                    "ok": code == 0, "exitCode": code, "stdout": stdout, "stderr": stderr,
                    "transport": "ssh"
                }))
            }
            SlotTarget::Linux { ssh_port, ssh_user, .. } => {
                if let Some(r) = self
                    .linux_desktop_call(slot, t, "POST", "/exec", Some(&json!({ "command": command })), 25_000)
                    .await
                {
                    return Ok(r);
                }
                let (code, stdout, stderr) =
                    ssh_exec(*ssh_port, ssh_user, &self.config.key_path, command, 20_000)
                        .await
                        .map_err(|e| ApiError::unavailable("ssh_exec_failed", e))?;
                Ok(json!({
                    "ok": code == 0, "exitCode": code, "stdout": stdout, "stderr": stderr,
                    "transport": "ssh"
                }))
            }
            SlotTarget::MacOs { agent_port, host_ssh_port, .. } => {
                let mut r = self
                    .macos_desktop_call(
                        slot,
                        *agent_port,
                        *host_ssh_port,
                        "POST",
                        "/exec",
                        Some(&json!({ "command": command })),
                        15_000,
                    )
                    .await
                    .map_err(|e| ApiError::unavailable("macos_agent_unreachable", e))?;
                if let Some(obj) = r.as_object_mut() {
                    let exit_code = obj
                        .get("exitCode")
                        .and_then(Value::as_i64)
                        .or_else(|| obj.get("exit_code").and_then(Value::as_i64))
                        .unwrap_or_else(|| {
                            if obj.get("ok").and_then(Value::as_bool) == Some(true) { 0 } else { 1 }
                        });
                    obj.insert("exitCode".into(), json!(exit_code));
                    if !obj.contains_key("stderr") {
                        obj.insert("stderr".into(), json!(""));
                    }
                }
                Ok(r)
            }
            SlotTarget::Android { serial, .. } => {
                self.android_run_shell(slot, serial, command, 20_000).await
            }
            SlotTarget::Ios { .. } => Err(ApiError::bad_request(
                "invalid_action",
                "unsupported x86sim action: exec",
            )),
            SlotTarget::Remote { slot, host, endpoint } => {
                Err(remote_slot_err(slot, host, endpoint))
            }
        }
    }

    async fn desktop_checkpoint(
        &self,
        slot: &str,
        t: &SlotTarget,
        payload: &Value,
    ) -> Result<Value, ApiError> {
        let (vmid, platform, qmp_sock) = match t {
            SlotTarget::Windows { vmid, qmp_sock, .. } => (*vmid, "windows", qmp_sock.clone()),
            SlotTarget::Linux { vmid, qmp_sock, .. } => (*vmid, "linux", qmp_sock.clone()),
            _ => {
                return Err(ApiError::bad_request(
                    "unsupported_platform",
                    format!("desktop_checkpoint on unsupported slot {slot}"),
                ))
            }
        };
        let sub = {
            let s = payload_str(payload, "subaction");
            if !s.is_empty() {
                s
            } else {
                let m = payload_str(payload, "mode");
                if !m.is_empty() { m } else { "list" }
            }
        }
        .trim()
        .to_lowercase();
        let vm_tools = Path::new(&self.config.vm_tools_dir);
        if sub == "list" {
            let list = self.checkpoint_mgr.list(vm_tools, vmid)?;
            let cps: Vec<Value> = list
                .iter()
                .map(|c| {
                    json!({
                        "name": c.name, "bytes": c.bytes,
                        "qmp_frozen": c.qmp_frozen, "created_at": c.created_at
                    })
                })
                .collect();
            return Ok(json!({
                "ok": true, "slot": slot, "platform": platform,
                "count": cps.len(), "checkpoints": cps
            }));
        }
        if !["save", "restore", "delete"].contains(&sub.as_str()) {
            return Err(ApiError::bad_request(
                "invalid_action",
                format!("invalid checkpoint subaction: {}", payload_str(payload, "subaction")),
            ));
        }
        let name = payload_str(payload, "name").trim().to_string();
        match sub.as_str() {
            "save" => {
                let flush = if platform == "windows" {
                    "Write-VolumeCache -DriveLetter C -ErrorAction SilentlyContinue"
                } else {
                    "sync"
                };
                let _ = self.exec_command(slot, t, flush).await;
                let qmp = if qmp_sock.exists() {
                    Some(self.get_qmp_client(slot, &qmp_sock))
                } else {
                    None
                };
                self.checkpoint_mgr
                    .save(vm_tools, vmid, slot, platform, qmp.as_deref(), &name)
                    .await
            }
            "restore" => {
                DesktopCheckpointManager::validate_checkpoint_name(&name)?;
                self.qmp_pool.lock().unwrap_or_else(|e| e.into_inner()).remove(slot);
                self.vnc_pool.lock().unwrap_or_else(|e| e.into_inner()).remove(slot);
                self.last_snapshot_elements.lock().unwrap_or_else(|e| e.into_inner()).remove(slot);
                self.slot_baselines.lock().unwrap_or_else(|e| e.into_inner()).remove(slot);
                self.agent.mark_ok(slot);
                let wait_ready = payload.get("wait_ready").and_then(Value::as_bool) != Some(false);
                self.checkpoint_mgr
                    .restore(
                        vm_tools,
                        vmid,
                        slot,
                        platform,
                        &name,
                        &format!("vm-pool@{vmid}.service"),
                        17700u16.saturating_add(vmid),
                        wait_ready,
                    )
                    .await
            }
            "delete" => {
                let mut v = self.checkpoint_mgr.delete(vm_tools, vmid, &name).await?;
                if let Some(obj) = v.as_object_mut() {
                    obj.insert("slot".into(), json!(slot));
                    obj.insert("platform".into(), json!(platform));
                }
                Ok(v)
            }
            _ => Err(ApiError::bad_request("invalid_action", "invalid checkpoint subaction")),
        }
    }
}

async fn android_grpc_tap(grpc: &EmulatorGrpcClient, x: i32, y: i32) -> Result<(), String> {
    grpc.send_touch(&[(0, x, y, 512)]).await?;
    tokio::time::sleep(Duration::from_millis(45)).await;
    grpc.send_touch(&[(0, x, y, 0)]).await
}

async fn android_grpc_long_press(grpc: &EmulatorGrpcClient, x: i32, y: i32) -> Result<(), String> {
    grpc.send_touch(&[(0, x, y, 512)]).await?;
    tokio::time::sleep(Duration::from_millis(750)).await;
    grpc.send_touch(&[(0, x, y, 0)]).await
}

async fn android_grpc_drag(
    grpc: &EmulatorGrpcClient,
    x1: i32,
    y1: i32,
    x2: i32,
    y2: i32,
    steps: i32,
) -> Result<(), String> {
    let n = steps.clamp(2, 30);
    grpc.send_touch(&[(0, x1, y1, 512)]).await?;
    tokio::time::sleep(Duration::from_millis(300)).await;
    for i in 1..=n {
        tokio::time::sleep(Duration::from_millis(16)).await;
        let x = x1 + (((x2 - x1) as f64) * (i as f64) / (n as f64)) as i32;
        let y = y1 + (((y2 - y1) as f64) * (i as f64) / (n as f64)) as i32;
        grpc.send_touch(&[(0, x, y, 512)]).await?;
    }
    tokio::time::sleep(Duration::from_millis(80)).await;
    grpc.send_touch(&[(0, x2, y2, 0)]).await
}

async fn android_grpc_swipe(
    grpc: &EmulatorGrpcClient,
    x1: i32,
    y1: i32,
    x2: i32,
    y2: i32,
    steps: i32,
) -> Result<(), String> {
    let n = steps.clamp(2, 24);
    grpc.send_touch(&[(0, x1, y1, 512)]).await?;
    for i in 1..=n {
        tokio::time::sleep(Duration::from_millis(18)).await;
        let x = x1 + (((x2 - x1) as f64) * (i as f64) / (n as f64)) as i32;
        let y = y1 + (((y2 - y1) as f64) * (i as f64) / (n as f64)) as i32;
        grpc.send_touch(&[(0, x, y, 512)]).await?;
    }
    tokio::time::sleep(Duration::from_millis(120)).await;
    grpc.send_touch(&[(0, x2, y2, 0)]).await
}

fn format_element_table(elements: &[UiElement]) -> String {
    if elements.is_empty() {
        return "(no interactive accessibility nodes)".to_string();
    }
    let mut lines = Vec::new();
    let mut len = 0usize;
    for el in elements {
        let label = if !el.name.is_empty() { el.name.as_str() } else { el.role.as_str() };
        let flags = if el.states.is_empty() {
            String::new()
        } else {
            format!(" [{}]", el.states.join(","))
        };
        let line = format!("{} {} \"{}\"{} @({},{})", el.ref_id, el.role, label, flags, el.cx, el.cy);
        if len + line.chars().count() + 1 > 2400 {
            break;
        }
        len += line.chars().count() + 1;
        lines.push(line);
    }
    lines.join("\n")
}

// ---------------------------------------------------------------------------
// File transfer / baseline / verify / record / batch core
// ---------------------------------------------------------------------------

impl FleetInner {
    fn resolve_transfer_local(&self, raw: &str, allow_missing: bool) -> Result<PathBuf, ApiError> {
        resolve_jailed_host_path(&self.config.files_dir(), raw, !allow_missing)
    }

    async fn handle_file_transfer(
        &self,
        slot: &str,
        t: &SlotTarget,
        action: &str,
        payload: &Value,
    ) -> Result<Value, ApiError> {
        let remote_path = payload_str(payload, "remote_path").trim().to_string();
        if remote_path.is_empty() || remote_path.contains('\0') {
            return Err(ApiError::bad_request("invalid_path", "file transfer requires valid remote_path"));
        }
        if t.platform() == "android" {
            if let Err(e) = validate_remote_path(&remote_path) {
                return Err(ApiError::bad_request("invalid_path", e.message));
            }
        }
        if action == "file_push" {
            let buf: Vec<u8>;
            let mut resolved_local: Option<PathBuf> = None;
            if payload.get("local_path").and_then(Value::as_str).map(|s| !s.trim().is_empty()).unwrap_or(false) {
                let local_raw = payload_str(payload, "local_path");
                let resolved = self.resolve_transfer_local(local_raw, false)?;
                buf = tokio::fs::read(&resolved)
                    .await
                    .map_err(|e| ApiError::bad_request("read_local_path_failed", format!("read local_path failed: {e}")))?;
                resolved_local = Some(resolved);
            } else if payload.get("content_base64").map(|v| !v.is_null()).unwrap_or(false) {
                let raw_b64 = payload_str(payload, "content_base64");
                buf = b64_decode(raw_b64)
                    .ok_or_else(|| ApiError::bad_request("invalid_payload", "invalid content_base64"))?;
            } else {
                return Err(ApiError::bad_request("invalid_payload", "file_push requires local_path or content_base64"));
            }
            if buf.len() > MAX_FILE_TRANSFER_BYTES {
                return Err(ApiError::new(
                    413,
                    "file_too_large",
                    format!("file_push exceeds {MAX_FILE_TRANSFER_BYTES} byte limit"),
                ));
            }
            let b64 = b64_encode(&buf);
            return match t {
                SlotTarget::Windows { .. } => self
                    .win_desktop_call(
                        slot,
                        t,
                        "POST",
                        "/file/push",
                        Some(&json!({ "remote_path": remote_path, "content_base64": b64 })),
                        25_000,
                    )
                    .await
                    .map_err(|e| ApiError::unavailable("win_agent_unreachable", e)),
                SlotTarget::MacOs { agent_port, host_ssh_port, .. } => self
                    .macos_desktop_call(
                        slot,
                        *agent_port,
                        *host_ssh_port,
                        "POST",
                        "/file/push",
                        Some(&json!({ "remote_path": remote_path, "content_base64": b64 })),
                        25_000,
                    )
                    .await
                    .map_err(|e| ApiError::unavailable("macos_agent_unreachable", e)),
                SlotTarget::Linux { .. } => {
                    if let Some(direct) = self
                        .linux_desktop_call(
                            slot,
                            t,
                            "POST",
                            "/file/push",
                            Some(&json!({ "remote_path": remote_path, "content_base64": b64 })),
                            25_000,
                        )
                        .await
                    {
                        return Ok(direct);
                    }
                    let dir = posix_dirname(&remote_path);
                    let cmd = if buf.is_empty() {
                        format!("mkdir -p {} && : > {}", shell_quote(&dir), shell_quote(&remote_path))
                    } else {
                        format!(
                            "mkdir -p {} && printf '%s' {} | base64 -d > {}",
                            shell_quote(&dir),
                            shell_quote(&b64),
                            shell_quote(&remote_path)
                        )
                    };
                    let r = self.exec_command(slot, t, &cmd).await?;
                    Ok(json!({
                        "ok": r.get("ok").and_then(Value::as_bool) != Some(false),
                        "platform": "linux", "remote_path": remote_path, "bytes": buf.len(),
                        "transport": r.get("transport").cloned().unwrap_or(json!("ssh"))
                    }))
                }
                SlotTarget::Android { serial, .. } => {
                    if let Some(resolved) = resolved_local {
                        let adb_bin = self.config.adb_bin.clone();
                        let serial_s = serial.clone();
                        let remote_c = remote_path.clone();
                        let local_c = resolved.to_string_lossy().into_owned();
                        let child = tokio::process::Command::new(&adb_bin)
                            .arg("-s")
                            .arg(&serial_s)
                            .arg("push")
                            .arg(&local_c)
                            .arg(&remote_c)
                            .stdin(Stdio::null())
                            .stdout(Stdio::piped())
                            .stderr(Stdio::piped())
                            .kill_on_drop(true)
                            .spawn()
                            .map_err(|e| ApiError::unavailable("adb_push_failed", e.to_string()))?;
                        let out = wait_child_output_timeout(
                            child,
                            Duration::from_secs(25),
                            "adb push timeout",
                        )
                        .await
                        .map_err(|e| ApiError::unavailable("adb_push_failed", e))?;
                        if !out.status.success() {
                            return Err(ApiError::unavailable(
                                "adb_push_failed",
                                String::from_utf8_lossy(&out.stderr).trim().to_string(),
                            ));
                        }
                        return Ok(json!({
                            "ok": true, "platform": "android", "serial": serial,
                            "remote_path": remote_path, "bytes": buf.len(), "transport": "adb-push"
                        }));
                    }
                    let dir = posix_dirname(&remote_path);
                    let cmd = if buf.is_empty() {
                        format!("mkdir -p {} && : > {}", shell_quote(&dir), shell_quote(&remote_path))
                    } else {
                        format!(
                            "mkdir -p {} && printf '%s' {} | base64 -d > {}",
                            shell_quote(&dir),
                            shell_quote(&b64),
                            shell_quote(&remote_path)
                        )
                    };
                    let r = self.exec_command(slot, t, &cmd).await?;
                    Ok(json!({
                        "ok": r.get("ok").and_then(Value::as_bool) != Some(false),
                        "platform": "android", "serial": serial, "remote_path": remote_path,
                        "bytes": buf.len(),
                        "transport": r.get("transport").cloned().unwrap_or(json!("persistent-adb"))
                    }))
                }
                SlotTarget::Ios { .. } => Ok(json!({
                    "ok": false, "status": 501, "platform": "ios",
                    "error": "file_push_unsupported_on_ios_without_app_container"
                })),
                SlotTarget::Remote { slot, host, endpoint } => Err(remote_slot_err(slot, host, endpoint)),
            };
        }
        // file_pull
        let mut res: Option<Value> = None;
        match t {
            SlotTarget::Windows { .. } => {
                res = Some(
                    self.win_desktop_call(
                        slot,
                        t,
                        "POST",
                        "/file/pull",
                        Some(&json!({ "remote_path": remote_path })),
                        25_000,
                    )
                    .await
                    .map_err(|e| ApiError::unavailable("win_agent_unreachable", e))?,
                );
            }
            SlotTarget::MacOs { agent_port, host_ssh_port, .. } => {
                res = Some(
                    self.macos_desktop_call(
                        slot,
                        *agent_port,
                        *host_ssh_port,
                        "POST",
                        "/file/pull",
                        Some(&json!({ "remote_path": remote_path })),
                        25_000,
                    )
                    .await
                    .map_err(|e| ApiError::unavailable("macos_agent_unreachable", e))?,
                );
            }
            SlotTarget::Linux { .. } => {
                if let Some(direct) = self
                    .linux_desktop_call(
                        slot,
                        t,
                        "POST",
                        "/file/pull",
                        Some(&json!({ "remote_path": remote_path })),
                        25_000,
                    )
                    .await
                {
                    res = Some(direct);
                }
                if res.is_none() {
                    let r = self.pull_via_exec(slot, t, &remote_path).await?;
                    res = Some(r);
                }
            }
            SlotTarget::Android { .. } => {
                let r = self.pull_via_exec(slot, t, &remote_path).await?;
                res = Some(r);
            }
            SlotTarget::Ios { .. } => {
                return Ok(json!({
                    "ok": false, "status": 501, "platform": "ios",
                    "error": "file_pull_unsupported_on_ios_without_app_container"
                }));
            }
            SlotTarget::Remote { slot, host, endpoint } => return Err(remote_slot_err(slot, host, endpoint)),
        }
        let mut res = res.unwrap_or_else(|| json!({ "ok": false }));
        if res.get("ok").and_then(Value::as_bool) == Some(true) {
            if let Some(local_raw) = payload.get("local_path").and_then(Value::as_str).filter(|s| !s.trim().is_empty()) {
                if let Some(b64) = res.get("content_base64").and_then(Value::as_str).map(String::from) {
                    let out_p = self.resolve_transfer_local(local_raw, true)?;
                    if let Some(parent) = out_p.parent() {
                        tokio::fs::create_dir_all(parent).await.map_err(|e| ApiError::internal(format!("mkdir failed: {e}")))?;
                    }
                    if let Some(bytes) = b64_decode(&b64) {
                        tokio::fs::write(&out_p, bytes)
                            .await
                            .map_err(|e| ApiError::internal(format!("write local_path failed: {e}")))?;
                        if let Some(obj) = res.as_object_mut() {
                            obj.insert("local_path".into(), json!(out_p.to_string_lossy()));
                        }
                    }
                }
            }
        }
        Ok(res)
    }

    async fn pull_via_exec(&self, slot: &str, t: &SlotTarget, remote_path: &str) -> Result<Value, ApiError> {
        let qp = shell_quote(remote_path);
        let cmd = format!(
            "if [ ! -f {qp} ]; then echo \"__MS_NOT_FOUND__\"; else sz=$(wc -c < {qp} 2>/dev/null || echo 0); if [ \"$sz\" -gt {MAX_FILE_TRANSFER_BYTES} ]; then echo \"__MS_TOO_LARGE__:$sz\"; elif [ \"$sz\" -eq 0 ]; then echo \"__MS_EMPTY__\"; else base64 -w0 {qp} 2>/dev/null || base64 {qp} | tr -d '\\r\\n'; fi; fi"
        );
        let r = self.exec_command(slot, t, &cmd).await?;
        let stdout = r.get("stdout").and_then(Value::as_str).unwrap_or("");
        if stdout.contains("__MS_NOT_FOUND__") {
            return Ok(json!({
                "ok": false, "status": 404, "platform": t.platform(),
                "remote_path": remote_path, "error": "file_not_found"
            }));
        }
        if stdout.contains("__MS_TOO_LARGE__:") {
            return Err(ApiError::new(
                413,
                "file_too_large",
                format!("file_pull exceeds {MAX_FILE_TRANSFER_BYTES} byte limit"),
            ));
        }
        if stdout.trim() == "__MS_EMPTY__" {
            return Ok(json!({
                "ok": true, "platform": t.platform(), "remote_path": remote_path,
                "bytes": 0, "content_base64": "",
                "transport": r.get("transport").cloned().unwrap_or(json!("exec"))
            }));
        }
        let b64: String = stdout.chars().filter(|c| !c.is_whitespace()).collect();
        let ok = r.get("ok").and_then(Value::as_bool) != Some(false);
        if !ok || b64.is_empty() {
            return Ok(json!({
                "ok": false, "status": 404, "platform": t.platform(),
                "remote_path": remote_path, "error": "file_not_found"
            }));
        }
        let raw = b64_decode(&b64).unwrap_or_default();
        if raw.len() > MAX_FILE_TRANSFER_BYTES {
            return Err(ApiError::new(
                413,
                "file_too_large",
                format!("file_pull exceeds {MAX_FILE_TRANSFER_BYTES} byte limit"),
            ));
        }
        Ok(json!({
            "ok": true, "platform": t.platform(), "remote_path": remote_path,
            "bytes": raw.len(), "content_base64": b64,
            "transport": r.get("transport").cloned().unwrap_or(json!("exec"))
        }))
    }

    async fn handle_baseline(
        self: &Arc<Self>,
        slot: &str,
        t: &SlotTarget,
        payload: &Value,
    ) -> Result<Value, ApiError> {
        let explicit_bundle = resolve_log_bundle_id(t.platform(), payload, None);
        let (log_res, frame_res, fg_res) = if t.platform() == "ios" && explicit_bundle.is_empty() {
            let (frame_r, fg_r) = tokio::join!(
                self.capture_slot_frame(slot, "png", 0, 0, true, false, false, "auto"),
                async { Box::pin(self.exec_slot_action_impl(slot, &json!({ "action": "foreground" }))).await },
            );
            let fg_bundle = fg_r
                .as_ref()
                .ok()
                .and_then(|v| {
                    v.get("bundle_id")
                        .or_else(|| v.get("app"))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(String::from)
                })
                .unwrap_or_default();
            let log_req = if fg_bundle.is_empty() {
                json!({ "action": "logs", "lines": 50 })
            } else {
                json!({ "action": "logs", "lines": 50, "bundle_id": fg_bundle })
            };
            let log_r = Box::pin(self.exec_slot_action_impl(slot, &log_req)).await;
            (log_r, frame_r, fg_r)
        } else {
            let log_req = if explicit_bundle.is_empty() {
                json!({ "action": "logs", "lines": 50 })
            } else {
                json!({ "action": "logs", "lines": 50, "bundle_id": explicit_bundle })
            };
            tokio::join!(
                async { Box::pin(self.exec_slot_action_impl(slot, &log_req)).await },
                self.capture_slot_frame(slot, "png", 0, 0, true, false, false, "auto"),
                async { Box::pin(self.exec_slot_action_impl(slot, &json!({ "action": "foreground" }))).await },
            )
        };
        let log_val = log_res.unwrap_or_else(|e| e.to_json());
        let log_ok = log_val.get("ok").and_then(Value::as_bool) != Some(false);
        let crash_count = if log_ok { count_log_crashes(t.platform(), &log_val) } else { 0 };
        let anr_count = if log_ok { numeric_field_i32(&log_val, "anrs") } else { 0 };
        let frame_hash = frame_res.map(|f| f.frame_hash).unwrap_or_default();
        let fg_val = fg_res.ok();
        let fg_ok = fg_val
            .as_ref()
            .map(|v| v.get("ok").and_then(Value::as_bool) != Some(false))
            .unwrap_or(false);
        let fg_json = if fg_ok {
            let v = fg_val.as_ref().unwrap();
            json!({
                "app": v.get("app").cloned().unwrap_or(json!("")),
                "title": v.get("title").cloned().unwrap_or(json!("")),
                "bundle_id": v.get("bundle_id").cloned().unwrap_or(json!(""))
            })
        } else {
            Value::Null
        };
        let baseline = SlotBaseline {
            slot: slot.to_string(),
            platform: t.platform().to_string(),
            captured_at: now_iso(),
            frame_hash: frame_hash.clone(),
            crash_count,
            anr_count,
            foreground: fg_json.clone(),
        };
        self.slot_baselines
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(slot.to_string(), baseline);
        Ok(json!({
            "ok": true,
            "slot": slot,
            "platform": t.platform(),
            "at_ms": now_ms(),
            "crash_count": crash_count,
            "anr_count": anr_count,
            "log_ok": log_ok,
            "frame_hash": frame_hash,
            "foreground": fg_json
        }))
    }

    async fn handle_verify(
        self: &Arc<Self>,
        slot: &str,
        t: &SlotTarget,
        payload: &Value,
    ) -> Result<Value, ApiError> {
        let platform = t.platform();
        let baseline_opt: Option<SlotBaseline> = if let Some(b) = payload.get("baseline").filter(|v| v.is_object()) {
            Some(slot_baseline_from_value(slot, platform, b))
        } else {
            self.slot_baselines
                .lock()
                .ok()
                .and_then(|m| m.get(slot).cloned())
        };

        let exp_fg = {
            let a = payload_str(payload, "expected_foreground").trim();
            if !a.is_empty() {
                a.to_string()
            } else {
                payload_str(payload, "foreground_contains").trim().to_string()
            }
        };
        let str_list = |key: &str| -> Vec<String> {
            payload
                .get(key)
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(String::from)
                        .collect()
                })
                .unwrap_or_default()
        };
        let mut exp_ui = str_list("expected_ui_text");
        if exp_ui.is_empty() {
            exp_ui = str_list("ui_contains");
        }
        let forb_ui = str_list("forbidden_ui_text");
        let want_clip = payload
            .get("expected_clipboard")
            .or_else(|| payload.get("clipboard_contains"))
            .map(|v| !v.is_null())
            .unwrap_or(false);
        let req_no_crash = payload.get("require_no_crash").and_then(Value::as_bool) != Some(false);
        let need_frame = payload
            .get("before_frame_hash")
            .and_then(Value::as_str)
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false)
            || bool_flag(payload.get("expect_frame_change"))
            || bool_flag(payload.get("require_pixel_changed"));
        let proc_checks = payload
            .get("process_checks")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let file_checks = payload
            .get("file_checks")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let sqlite_checks = payload
            .get("sqlite_checks")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        let fg_fut = async {
            if !exp_fg.is_empty() {
                Some(
                    Box::pin(self.exec_slot_action_impl(slot, &json!({ "action": "foreground" })))
                        .await
                        .unwrap_or_else(|e| e.to_json()),
                )
            } else {
                None
            }
        };
        let snap_fut = async {
            if !exp_ui.is_empty() || !forb_ui.is_empty() {
                Some(
                    Box::pin(self.exec_slot_action_impl(
                        slot,
                        &json!({ "action": "snapshot", "max": 120 }),
                    ))
                    .await
                    .unwrap_or_else(|e| e.to_json()),
                )
            } else {
                None
            }
        };
        let clip_fut = async {
            if want_clip {
                Some(
                    Box::pin(self.exec_slot_action_impl(
                        slot,
                        &json!({ "action": "clipboard", "subaction": "get" }),
                    ))
                    .await
                    .unwrap_or_else(|e| e.to_json()),
                )
            } else {
                None
            }
        };
        let log_bundle_id = resolve_log_bundle_id(platform, payload, baseline_opt.as_ref());
        let logs_fut = async {
            if req_no_crash {
                let req = if log_bundle_id.is_empty() {
                    json!({ "action": "logs", "lines": 50 })
                } else {
                    json!({ "action": "logs", "lines": 50, "bundle_id": log_bundle_id })
                };
                Some(
                    Box::pin(self.exec_slot_action_impl(slot, &req))
                        .await
                        .unwrap_or_else(|e| e.to_json()),
                )
            } else {
                None
            }
        };
        let frame_fut = async {
            if need_frame {
                self.capture_slot_frame(slot, "png", 0, 0, true, false, false, "auto")
                    .await
                    .ok()
                    .map(|f| f.frame_hash)
            } else {
                None
            }
        };
        let proc_fut = async {
            if !proc_checks.is_empty() {
                Some(
                    Box::pin(self.exec_slot_action_impl(slot, &json!({ "action": "processes" })))
                        .await
                        .unwrap_or_else(|e| e.to_json()),
                )
            } else {
                None
            }
        };
        let (fg_res, snap_res, clip_res, logs_res, frame_hash, proc_res) = tokio::join!(
            fg_fut,
            snap_fut,
            clip_fut,
            logs_fut,
            frame_fut,
            proc_fut
        );

        let mut file_results = Vec::new();
        for fc in &file_checks {
            file_results.push(self.run_guest_file_check(slot, t, fc).await);
        }
        let mut sqlite_results = Vec::new();
        for sc in &sqlite_checks {
            sqlite_results.push(self.run_guest_sqlite_check(slot, t, sc).await);
        }

        let signals = VerifySignals {
            foreground: fg_res,
            snapshot: snap_res,
            clipboard: clip_res,
            frame_hash,
            logs: logs_res,
            processes: proc_res,
            file_results,
            sqlite_results,
        };
        Ok(evaluate_verification(slot, platform, payload, baseline_opt.as_ref(), &signals))
    }

    async fn run_guest_file_check(&self, slot: &str, t: &SlotTarget, check: &Value) -> Value {
        let remote_path = {
            let p = check.get("path").and_then(Value::as_str).unwrap_or("");
            if p.trim().is_empty() {
                check.get("remote_path").and_then(Value::as_str).unwrap_or("").trim().to_string()
            } else {
                p.trim().to_string()
            }
        };
        if remote_path.is_empty() {
            return json!({ "ok": false, "path": "", "error": "missing_path" });
        }
        let expect_exists = check.get("exists").and_then(Value::as_bool) != Some(false);
        let pull_res = self
            .handle_file_transfer(slot, t, "file_pull", &json!({ "remote_path": remote_path }))
            .await
            .unwrap_or_else(|e| json!({ "ok": false, "error": e.message }));
        if pull_res.get("ok").and_then(Value::as_bool) == Some(false) {
            let err_txt = pull_res.get("error").and_then(Value::as_str).unwrap_or("").to_string();
            let low = err_txt.to_lowercase();
            let not_found = low.contains("not_found") || low.contains("no such file") || low.contains("cannot find");
            if !expect_exists && not_found {
                return json!({ "ok": true, "path": remote_path, "exists": false });
            }
            let err_out = if err_txt.is_empty() { "file_pull_failed".to_string() } else { err_txt };
            return json!({ "ok": false, "path": remote_path, "exists": false, "error": err_out });
        }
        let buf = pull_res
            .get("content_base64")
            .and_then(Value::as_str)
            .and_then(b64_decode)
            .unwrap_or_default();
        if !expect_exists {
            return json!({
                "ok": false, "path": remote_path, "exists": true, "bytes": buf.len(),
                "error": "file_exists_unexpectedly"
            });
        }
        let digest = Sha256::digest(&buf);
        let sha: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        let text = String::from_utf8_lossy(&buf);
        let mut reasons: Vec<String> = Vec::new();
        if let Some(want) = check.get("sha256").and_then(Value::as_str) {
            if !want.trim().is_empty() && sha.to_lowercase() != want.trim().to_lowercase() {
                reasons.push(format!("sha256_mismatch:{}", &sha[..sha.len().min(12)]));
            }
        }
        if let Some(contains) = check.get("contains") {
            let needle = match contains {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            if !text.contains(&needle) {
                reasons.push("content_missing".into());
            }
        }
        if let Some(min_bytes) = check.get("min_bytes").and_then(as_f64_value) {
            if (buf.len() as f64) < min_bytes {
                reasons.push(format!("too_small:{}", buf.len()));
            }
        }
        let mut out = Map::new();
        out.insert("ok".into(), json!(reasons.is_empty()));
        out.insert("path".into(), json!(remote_path));
        out.insert("exists".into(), json!(true));
        out.insert("bytes".into(), json!(buf.len()));
        out.insert("sha256".into(), json!(sha));
        if !reasons.is_empty() {
            out.insert("reasons".into(), json!(reasons));
        }
        Value::Object(out)
    }

    async fn run_host_sqlite_fallback(
        &self,
        slot: &str,
        t: &SlotTarget,
        db_path: &str,
        query: &str,
        py_code: &str,
    ) -> Result<String, String> {
        let pull_res = self
            .handle_file_transfer(slot, t, "file_pull", &json!({ "remote_path": db_path }))
            .await
            .map_err(|e| e.message)?;
        if pull_res.get("ok").and_then(Value::as_bool) != Some(true) {
            return Err(pull_res
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("sqlite_file_pull_failed")
                .to_string());
        }
        let b64 = pull_res
            .get("content_base64")
            .and_then(Value::as_str)
            .ok_or_else(|| "sqlite_file_pull_missing_content".to_string())?;
        let raw = b64_decode(b64).ok_or_else(|| "sqlite_file_pull_invalid_base64".to_string())?;
        let tmp_dir = std::env::temp_dir().join(format!("ms-sqlite-{}", uuid::Uuid::new_v4().simple()));
        tokio::fs::create_dir_all(&tmp_dir)
            .await
            .map_err(|e| format!("sqlite tmpdir failed: {e}"))?;
        let _guard = TempDirGuard(tmp_dir.clone());
        let local_db = tmp_dir.join("target.db");
        tokio::fs::write(&local_db, raw)
            .await
            .map_err(|e| format!("sqlite write failed: {e}"))?;
        for suffix in ["-wal", "-shm"] {
            if let Ok(side) = self
                .handle_file_transfer(slot, t, "file_pull", &json!({ "remote_path": format!("{db_path}{suffix}") }))
                .await
            {
                if side.get("ok").and_then(Value::as_bool) == Some(true) {
                    if let Some(sb64) = side.get("content_base64").and_then(Value::as_str) {
                        if let Some(sraw) = b64_decode(sb64) {
                            if !sraw.is_empty() {
                                let _ = tokio::fs::write(tmp_dir.join(format!("target.db{suffix}")), sraw).await;
                            }
                        }
                    }
                }
            }
        }
        let child = tokio::process::Command::new("python3")
            .arg("-c")
            .arg(py_code)
            .arg(local_db.as_os_str())
            .arg(query)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| format!("host python3 sqlite spawn failed: {e}"))?;
        let out = wait_child_output_timeout(child, Duration::from_secs(10), "host sqlite query timeout").await?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(if err.is_empty() { "host_sqlite_query_failed".into() } else { err });
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    }

    async fn run_guest_sqlite_check(&self, slot: &str, t: &SlotTarget, check: &Value) -> Value {
        let db_path = {
            let p = check.get("db_path").and_then(Value::as_str).unwrap_or("");
            if p.trim().is_empty() {
                check.get("path").and_then(Value::as_str).unwrap_or("").trim().to_string()
            } else {
                p.trim().to_string()
            }
        };
        let query = check.get("query").and_then(Value::as_str).unwrap_or("").trim().to_string();
        if db_path.is_empty() || query.is_empty() {
            return json!({ "ok": false, "db_path": db_path, "error": "missing_db_path_or_query" });
        }
        if t.platform() == "ios" {
            return json!({ "ok": false, "db_path": db_path, "error": "sqlite_check_unsupported_on_ios" });
        }
        let py_code = "import sqlite3, json, sys; con = sqlite3.connect('file:' + sys.argv[1] + '?mode=ro', uri=True); cur = con.execute(sys.argv[2]); rows = cur.fetchall(); print(json.dumps({'ok': True, 'count': len(rows), 'rows': rows[:50]}, default=str))";
        let stdout = if t.platform() == "windows" {
            match self.run_host_sqlite_fallback(slot, t, &db_path, &query, py_code).await {
                Ok(out) => out,
                Err(pull_err) => {
                    let b64_py = b64_encode(py_code.as_bytes());
                    let b64_db = b64_encode(db_path.as_bytes());
                    let b64_sql = b64_encode(query.as_bytes());
                    let cmd = format!(
                        "python -c \"import base64,sys; code=base64.b64decode('{b64_py}').decode(); sys.argv=['q',base64.b64decode('{b64_db}').decode(),base64.b64decode('{b64_sql}').decode()]; exec(code)\""
                    );
                    match self.exec_command(slot, t, &cmd).await {
                        Ok(r) if r.get("ok").and_then(Value::as_bool) != Some(false) => {
                            r.get("stdout").and_then(Value::as_str).unwrap_or("").trim().to_string()
                        }
                        _ => {
                            return json!({
                                "ok": false, "db_path": db_path,
                                "error": pull_err.chars().take(200).collect::<String>()
                            });
                        }
                    }
                }
            }
        } else {
            let cmd = match t.platform() {
                // Retail macOS bundles native /usr/bin/sqlite3 (avoids Xcode CLT python3 stub dialog).
                "macos" => format!(
                    "[ -f {} ] && /usr/bin/sqlite3 -readonly -json {} {}",
                    shell_quote(&db_path),
                    shell_quote(&db_path),
                    shell_quote(&query)
                ),
                "android" => format!(
                    "[ -f {} ] && sqlite3 -readonly {} {}",
                    shell_quote(&db_path),
                    shell_quote(&db_path),
                    shell_quote(&query)
                ),
                _ => format!(
                    "python3 -c {} {} {}",
                    shell_quote(py_code),
                    shell_quote(&db_path),
                    shell_quote(&query)
                ),
            };
            let r = match self.exec_command(slot, t, &cmd).await {
                Ok(r) => r,
                Err(e) => {
                    return json!({ "ok": false, "db_path": db_path, "error": e.message });
                }
            };
            if r.get("ok").and_then(Value::as_bool) == Some(false) {
                let err_src = r
                    .get("stderr")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .or_else(|| r.get("error").and_then(Value::as_str))
                    .unwrap_or("sqlite_exec_failed");
                let low = err_src.to_lowercase();
                let missing_tool = low.contains("not found")
                    || low.contains("not recognized")
                    || low.contains("no developer tools")
                    || low.contains("xcode-select");
                if missing_tool {
                    match self.run_host_sqlite_fallback(slot, t, &db_path, &query, py_code).await {
                        Ok(out) => out,
                        Err(pull_err) => {
                            return json!({
                                "ok": false, "db_path": db_path,
                                "error": pull_err.chars().take(200).collect::<String>()
                            });
                        }
                    }
                } else {
                    return json!({
                        "ok": false, "db_path": db_path,
                        "error": err_src.chars().take(200).collect::<String>()
                    });
                }
            } else {
                r.get("stdout").and_then(Value::as_str).unwrap_or("").trim().to_string()
            }
        };
        let (rows, row_count) = parse_sqlite_stdout(&stdout);
        let serialized = rows.to_string();
        let mut reasons: Vec<String> = Vec::new();
        if let Some(min_rows) = check.get("min_rows").and_then(as_f64_value) {
            if (row_count as f64) < min_rows {
                reasons.push(format!("row_count:{row_count}<{}", min_rows as i64));
            }
        }
        if let Some(exp) = check.get("expected_contains").and_then(Value::as_str) {
            if !serialized.contains(exp) {
                reasons.push("expected_contains_missing".into());
            }
        }
        if let Some(nonce) = check.get("nonce").and_then(Value::as_str) {
            if !serialized.contains(nonce) {
                reasons.push("nonce_missing".into());
            }
        }
        let mut out = Map::new();
        out.insert("ok".into(), json!(reasons.is_empty()));
        out.insert("db_path".into(), json!(db_path));
        out.insert("row_count".into(), json!(row_count));
        if !reasons.is_empty() {
            out.insert("reasons".into(), json!(reasons));
        }
        Value::Object(out)
    }

    async fn handle_record(self: &Arc<Self>, slot: &str, payload: &Value) -> Result<Value, ApiError> {
        let sub = {
            let s = payload_str(payload, "subaction");
            if !s.is_empty() {
                s.to_string()
            } else {
                let m = payload_str(payload, "mode");
                if !m.is_empty() { m.to_string() } else { "status".to_string() }
            }
        }
        .trim()
        .to_lowercase();
        if sub == "status" {
            let rec = self
                .active_recorders
                .lock()
                .ok()
                .and_then(|m| m.get(slot).cloned());
            return match rec {
                None => Ok(json!({ "ok": true, "slot": slot, "recording": false })),
                Some(rec) => Ok(json!({
                    "ok": true, "slot": slot, "recording": true,
                    "path": rec.out_path.to_string_lossy(),
                    "frames": rec.frames.load(Ordering::Relaxed),
                    "fps": rec.fps,
                    "elapsed_ms": now_ms().saturating_sub(rec.started_ms),
                })),
            };
        }
        if sub == "stop" {
            return Ok(self.stop_recorder(slot).await);
        }
        if sub != "start" {
            return Err(ApiError::bad_request(
                "invalid_action",
                format!("invalid record subaction: {}", payload_str(payload, "subaction")),
            ));
        }
        let clean_fps = (payload_f64(payload, "fps").unwrap_or(5.0).trunc() as u32).clamp(1, 15);
        let max_sec = (payload_f64(payload, "max_secs").unwrap_or(30.0).trunc() as u64).clamp(2, 120);
        let artifacts_dir = self.config.artifacts_dir();
        let out_raw = payload_str(payload, "out").trim().to_string();
        let out_path: PathBuf;
        if !out_raw.is_empty() {
            // Jail check MUST happen before checking .mp4 / ffmpeg so traversal always yields 403.
            let resolved = resolve_jailed_host_path(&artifacts_dir, &out_raw, false)?;
            out_path = resolved;
        } else {
            let _ = tokio::fs::create_dir_all(&artifacts_dir).await;
            out_path = artifacts_dir.join(format!("rec-{slot}-{}.mp4", now_ms()));
        }
        let out_str = out_path.to_string_lossy().into_owned();
        if !out_str.ends_with(".mp4") {
            return Err(ApiError::bad_request("invalid_path", "record output must end with .mp4"));
        }
        let ffmpeg_bin = match find_ffmpeg() {
            Some(b) => b,
            None => return Err(ApiError::new(503, "ffmpeg_unavailable", "ffmpeg binary not found on host")),
        };
        let recorder_active = {
            let m = self.active_recorders.lock().unwrap_or_else(|e| e.into_inner());
            m.contains_key(slot)
        };
        if recorder_active {
            let _ = self.stop_recorder(slot).await;
        }
        if let Some(parent) = out_path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|e| ApiError::internal(format!("mkdir record dir: {e}")))?;
        }
        let first = self.capture_slot_frame(slot, "png", 0, 0, true, false, false, "auto").await?;
        let mut cmd = tokio::process::Command::new(&ffmpeg_bin);
        cmd.arg("-y")
            .arg("-loglevel")
            .arg("error")
            .arg("-f")
            .arg("image2pipe")
            .arg("-vcodec")
            .arg("png")
            .arg("-r")
            .arg(clean_fps.to_string())
            .arg("-i")
            .arg("pipe:0")
            .arg("-vf")
            .arg("scale=trunc(iw/2)*2:trunc(ih/2)*2")
            .arg("-c:v")
            .arg("libx264")
            .arg("-preset")
            .arg("ultrafast")
            .arg("-pix_fmt")
            .arg("yuv420p")
            .arg("-movflags")
            .arg("+faststart")
            .arg(&out_str)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let child = cmd
            .spawn()
            .map_err(|e| ApiError::new(503, "ffmpeg_unavailable", format!("spawn ffmpeg failed: {e}")))?;
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let frames = Arc::new(AtomicU64::new(0));
        let started_ms = now_ms();
        let inner = self.clone();
        let slot_c = slot.to_string();
        let out_c = out_path.clone();
        let frames_c = frames.clone();
        let handle = tokio::spawn(run_recorder_task(
            inner,
            slot_c,
            out_c,
            clean_fps,
            max_sec,
            first.buffer,
            frames_c,
            child,
            stop_rx,
            started_ms,
        ));
        let rec = Arc::new(ActiveRecorder {
            out_path: out_path.clone(),
            fps: clean_fps,
            started_ms,
            frames,
            stop_tx,
            join: tokio::sync::Mutex::new(Some(handle)),
        });
        self.active_recorders
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(slot.to_string(), rec);
        Ok(json!({
            "ok": true, "slot": slot, "recording": true,
            "path": out_str, "fps": clean_fps, "max_secs": max_sec
        }))
    }

    async fn stop_recorder(&self, slot: &str) -> Value {
        let rec = self
            .active_recorders
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(slot);
        let Some(rec) = rec else {
            return json!({ "ok": true, "slot": slot, "recording": false, "already_stopped": true });
        };
        let _ = rec.stop_tx.send(true);
        let join = rec.join.lock().await.take();
        if let Some(h) = join {
            let _ = h.await;
        }
        let bytes = tokio::fs::metadata(&rec.out_path)
            .await
            .map(|m| m.len())
            .unwrap_or(0);
        json!({
            "ok": bytes > 0, "slot": slot, "recording": false,
            "path": rec.out_path.to_string_lossy(),
            "frames": rec.frames.load(Ordering::Relaxed),
            "fps": rec.fps,
            "duration_ms": now_ms().saturating_sub(rec.started_ms),
            "bytes": bytes
        })
    }
}

fn posix_dirname(p: &str) -> String {
    match p.rfind('/') {
        Some(0) => "/".to_string(),
        Some(idx) => p[..idx].to_string(),
        None => ".".to_string(),
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_recorder_task(
    inner: Arc<FleetInner>,
    slot: String,
    out_path: PathBuf,
    fps: u32,
    max_secs: u64,
    first_frame: Vec<u8>,
    frames: Arc<AtomicU64>,
    mut child: tokio::process::Child,
    mut stop_rx: tokio::sync::watch::Receiver<bool>,
    started_ms: u64,
) -> RecorderSummary {
    let mut stdin = child.stdin.take();
    if let Some(si) = &mut stdin {
        if tokio::io::AsyncWriteExt::write_all(si, &first_frame).await.is_ok() {
            frames.fetch_add(1, Ordering::Relaxed);
        }
    }
    let interval_ms = (1000u64 / fps.max(1) as u64).max(50);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(max_secs.max(2));
    loop {
        if *stop_rx.borrow() {
            break;
        }
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => break,
            changed = stop_rx.changed() => {
                if changed.is_err() || *stop_rx.borrow() { break; }
            }
            _ = tokio::time::sleep(Duration::from_millis(interval_ms)) => {
                if let Ok(f) = inner.capture_slot_frame(&slot, "png", 0, 0, true, false, false, "auto").await {
                    if let Some(si) = &mut stdin {
                        let wrote = tokio::time::timeout(Duration::from_secs(3), tokio::io::AsyncWriteExt::write_all(si, &f.buffer))
                            .await
                            .map(|r| r.is_ok())
                            .unwrap_or(false);
                        if wrote {
                            let _ = tokio::io::AsyncWriteExt::flush(si).await;
                            frames.fetch_add(1, Ordering::Relaxed);
                        } else {
                            break;
                        }
                    } else {
                        break;
                    }
                }
            }
        }
    }
    drop(stdin);
    match tokio::time::timeout(Duration::from_secs(5), child.wait()).await {
        Ok(_) => {}
        Err(_) => {
            let _ = child.kill().await;
        }
    }
    RecorderSummary { out_path, frames: frames.load(Ordering::Relaxed), fps, started_ms }
}

// ---------------------------------------------------------------------------
// Unified slot action dispatch (wrapper + core)
// ---------------------------------------------------------------------------

fn build_capabilities(inner: &FleetInner, slot: Option<&str>) -> Value {
    let caps = platform_capabilities_json();
    let Some(raw) = slot.map(str::trim).filter(|s| !s.is_empty()) else {
        return json!({ "ok": true, "platforms": caps });
    };
    match resolve_slot_target(&inner.config, raw) {
        Ok(t) => {
            if let Some(e) = remote_err_for_target(&t) {
                return api_err_with_status(&e);
            }
            let platform = t.platform();
            let mut out = Map::new();
            out.insert("ok".into(), json!(true));
            out.insert("slot".into(), json!(raw));
            if let Some(Value::Object(obj)) = caps.get(platform) {
                for (k, v) in obj {
                    out.insert(k.clone(), v.clone());
                }
            }
            out.insert("platform".into(), json!(platform));
            let vp = inner.current_viewport(raw, platform);
            out.insert("viewport".into(), serde_json::to_value(vp).unwrap_or(json!({})));
            out.insert("is_host_vm".into(), json!(t.is_host_vm()));
            let role = t.role();
            if !role.is_empty() {
                out.insert("role".into(), json!(role));
            }
            Value::Object(out)
        }
        Err(e) => api_err_with_status(&e),
    }
}

fn is_read_only_action(action: &str, subaction: &str, mode: &str, payload: &Value) -> bool {
    if READ_ONLY_ACTIONS.contains(&action) {
        return true;
    }
    if action == "clipboard" {
        return resolve_clipboard_op(subaction, mode, payload) == "get";
    }
    if action == "checkpoint" {
        let s = if !subaction.is_empty() { subaction } else { payload_str(payload, "op") };
        return s.is_empty() || s.eq_ignore_ascii_case("list");
    }
    if action == "record" {
        let s = if !subaction.is_empty() {
            subaction
        } else if !mode.is_empty() {
            mode
        } else {
            "status"
        };
        return s.eq_ignore_ascii_case("status");
    }
    false
}

fn is_x86_target_not_found_error(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("nothing on screen matches")
        || lower.contains("no element matches")
        || lower.contains("target not found")
}

impl FleetInner {
    fn build_target_not_found_error<'a>(
        self: &'a Arc<Self>,
        slot: &'a str,
        t: &'a SlotTarget,
        target_str: &'a str,
        mut cur_els: Vec<UiElement>,
        hint: Option<String>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ApiError> + Send + 'a>> {
        Box::pin(async move {
            if cur_els.is_empty() {
                let _ = self.exec_slot_action_impl(slot, &json!({ "action": "snapshot", "max": 80 })).await;
                cur_els = self
                    .last_snapshot_elements
                    .lock()
                    .ok()
                    .and_then(|m| m.get(slot).cloned())
                    .unwrap_or_default();
            }
            let platform = t.platform();
            let candidates = rank_target_candidates(&cur_els, target_str, 5);
            let fg_val = self
                .exec_slot_action_core(slot, t, &json!({ "action": "foreground" }))
                .await
                .ok();
            let mut extra = Map::new();
            extra.insert("candidates".into(), json!(candidates));
            extra.insert("element_count".into(), json!(cur_els.len()));
            if let Some(h) = hint.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                extra.insert("hint".into(), json!(h));
            }
            if let Some(mut fg) = fg_val {
                if fg.get("ok").and_then(Value::as_bool) != Some(false) {
                    let last_vp = fg
                        .get("viewport")
                        .and_then(|v| serde_json::from_value::<Viewport>(v.clone()).ok())
                        .or_else(|| self.current_viewport_opt(slot));
                    let vp = resolve_slot_viewport(platform, last_vp.as_ref(), 0, 0);
                    normalize_foreground_value(&mut fg, platform, vp);
                    extra.insert("foreground".into(), json!({
                        "app": fg.get("app").cloned().unwrap_or(json!("")),
                        "title": fg.get("title").cloned().unwrap_or(json!("")),
                        "bundle_id": fg.get("bundle_id").cloned().unwrap_or(json!(""))
                    }));
                }
            }
            ApiError::not_found("target_not_found", format!("target not found on {slot}: {target_str}"))
                .with_extra(Value::Object(extra))
        })
    }

    async fn exec_slot_action_core(
        self: &Arc<Self>,
        slot: &str,
        t: &SlotTarget,
        payload: &Value,
    ) -> Result<Value, ApiError> {
        let action = payload_str(payload, "action");
        let subaction = payload_str(payload, "subaction");
        let mode = payload_str(payload, "mode");
        let pkg_name = {
            let mut p = payload_str(payload, "package");
            if p.is_empty() { p = payload_str(payload, "bundle_id"); }
            if p.is_empty() { p = payload_str(payload, "bundleId"); }
            if p.is_empty() { p = payload_str(payload, "app"); }
            p.to_string()
        };
        let platform = t.platform();

        match action {
            "capabilities" => return Ok(build_capabilities(self, Some(slot))),
            "baseline" => return self.handle_baseline(slot, t, payload).await,
            "verify" => return self.handle_verify(slot, t, payload).await,
            "record" => return self.handle_record(slot, payload).await,
            "file_push" | "file_pull" => {
                return self.handle_file_transfer(slot, t, action, payload).await
            }
            "batch" if platform != "ios" && platform != "macos" => {
                let steps_opt = payload.get("steps").and_then(Value::as_array).cloned();
                let Some(steps) = steps_opt.filter(|s| !s.is_empty() && s.len() <= 32) else {
                    return Err(ApiError::bad_request(
                        "invalid_batch",
                        "batch action requires steps array (1..32)",
                    ));
                };
                let mut step_results: Vec<Value> = Vec::new();
                for st in &steps {
                    let act = payload_str(st, "action").to_string();
                    match Box::pin(self.exec_slot_action_impl(slot, st)).await {
                        Ok(r) => {
                            let ok = r.get("ok").and_then(Value::as_bool) != Some(false)
                                && r.get("verdict").and_then(Value::as_str) != Some("fail");
                            step_results.push(json!({ "ok": ok, "action": act, "result": r }));
                            if !ok {
                                break;
                            }
                        }
                        Err(e) => {
                            step_results.push(json!({ "ok": false, "action": act, "error": e.message }));
                            break;
                        }
                    }
                }
                let all_ok = step_results.len() == steps.len()
                    && step_results
                        .iter()
                        .all(|r| r.get("ok").and_then(Value::as_bool) == Some(true));
                return Ok(json!({
                    "ok": all_ok, "slot": slot, "platform": platform,
                    "count": step_results.len(), "steps": step_results
                }));
            }
            _ => {}
        }

        let mut x = payload_f64(payload, "x");
        let mut y = payload_f64(payload, "y");
        let mut matched_target: Option<Value> = None;
        let target_str = payload_str(payload, "target").trim().to_string();
        if ["tap", "click", "double_click", "right_click"].contains(&action)
            && !target_str.is_empty()
            && !(platform == "ios" && action == "tap")
            && (x.is_none() || y.is_none())
        {
            let mut els = self
                .last_snapshot_elements
                .lock()
                .ok()
                .and_then(|m| m.get(slot).cloned())
                .unwrap_or_default();
            let mut found = find_element_by_target(&els, &target_str);
            if found.is_none() {
                let _ = Box::pin(self.exec_slot_action_impl(slot, &json!({ "action": "snapshot", "max": 80 }))).await;
                els = self
                    .last_snapshot_elements
                    .lock()
                    .ok()
                    .and_then(|m| m.get(slot).cloned())
                    .unwrap_or_default();
                found = find_element_by_target(&els, &target_str);
            }
            match found {
                Some(el) => {
                    x = Some(el.cx as f64);
                    y = Some(el.cy as f64);
                    matched_target = Some(json!({
                        "ref": el.ref_id, "role": el.role, "name": el.name,
                        "cx": el.cx, "cy": el.cy
                    }));
                }
                None => {
                    if platform == "ios" && action == "click" {
                        if let SlotTarget::Ios { phone, .. } = t {
                            let r = self
                                .x86_tap(&self.ios_driver, phone, &target_str, payload_str(payload, "after"))
                                .await?;
                            let err_msg = r.get("error").and_then(Value::as_str).unwrap_or("");
                            if r.get("ok").and_then(Value::as_bool) != Some(false)
                                || !is_x86_target_not_found_error(err_msg)
                            {
                                return Ok(r);
                            }
                            return Err(self
                                .build_target_not_found_error(slot, t, &target_str, els, Some(err_msg.to_string()))
                                .await);
                        }
                    }
                    return Err(self
                        .build_target_not_found_error(slot, t, &target_str, els, None)
                        .await);
                }
            }
        }

        let mut res = match t {
            SlotTarget::Ios { .. } | SlotTarget::MacOs { .. } => {
                self.core_x86sim(slot, t, payload, &pkg_name, x, y).await?
            }
            SlotTarget::Windows { .. } => {
                self.core_windows(slot, t, payload, &pkg_name, x, y).await?
            }
            SlotTarget::Linux { .. } => {
                self.core_linux(slot, t, payload, &pkg_name, x, y).await?
            }
            SlotTarget::Android { .. } => {
                self.core_android(slot, t, payload, &pkg_name, x, y).await?
            }
            SlotTarget::Remote { slot: s, host, endpoint } => {
                return Err(remote_slot_err(s, host, endpoint))
            }
        };
        if platform == "ios"
            && action == "tap"
            && !target_str.is_empty()
            && res.get("ok").and_then(Value::as_bool) == Some(false)
        {
            let err_msg = res.get("error").and_then(Value::as_str).unwrap_or("");
            if is_x86_target_not_found_error(err_msg) {
                let cached_els = self
                    .last_snapshot_elements
                    .lock()
                    .ok()
                    .and_then(|m| m.get(slot).cloned())
                    .unwrap_or_default();
                return Err(self
                    .build_target_not_found_error(slot, t, &target_str, cached_els, Some(err_msg.to_string()))
                    .await);
            }
        }
        if let Some(matched) = matched_target {
            if let Some(obj) = res.as_object_mut() {
                obj.insert("matched".into(), matched);
            }
        }
        Ok(res)
    }

    async fn exec_slot_action_impl(
        self: &Arc<Self>,
        slot: &str,
        payload: &Value,
    ) -> Result<Value, ApiError> {
        let t = resolve_slot_target(&self.config, slot)?;
        if let Some(e) = remote_err_for_target(&t) {
            return Err(e);
        }
        let action = payload_str(payload, "action").to_string();
        let subaction = payload_str(payload, "subaction").to_string();
        let mode = payload_str(payload, "mode").to_string();
        let is_read_only = is_read_only_action(&action, &subaction, &mode, payload);
        if t.is_host_vm() && !is_read_only && payload.get("allow_host_control").and_then(Value::as_bool) != Some(true) {
            let role = t.role();
            return Err(
                ApiError::forbidden(
                    "host_vm_protected",
                    format!("slot {slot} is a protected host VM ({role}); mutating actions require allow_host_control"),
                )
                .with_extra(json!({ "role": role })),
            );
        }
        if !is_read_only {
            self.invalidate_frame_cache(slot);
        }
        let cur_vp = self.current_viewport(slot, t.platform());
        let norm_payload = resolve_norm1000_payload(payload, &cur_vp);
        let interactive_write = INTERACTIVE_WRITE_ACTIONS.contains(&action.as_str());
        let prev_els = if action == "snapshot" || interactive_write {
            self.last_snapshot_elements
                .lock()
                .ok()
                .and_then(|m| m.get(slot).cloned())
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let raw_observe = payload
            .get("observe")
            .and_then(Value::as_str)
            .map(String::from)
            .or_else(|| {
                if interactive_write && t.platform() != "ios" {
                    payload.get("after").and_then(Value::as_str).map(String::from)
                } else {
                    None
                }
            })
            .unwrap_or_default()
            .trim()
            .to_lowercase();
        let observe_mode = if (raw_observe == "diff" || raw_observe == "full") && interactive_write {
            raw_observe
        } else {
            String::new()
        };
        let before_hash = if !observe_mode.is_empty() {
            self.capture_slot_frame(slot, "png", 0, 0, false, false, false, "auto")
                .await
                .ok()
                .map(|f| f.frame_hash)
                .unwrap_or_default()
        } else {
            String::new()
        };

        let mut res = self.exec_slot_action_core(slot, &t, &norm_payload).await?;

        if action == "snapshot" && res.is_object() {
            let res_vp = res
                .get("viewport")
                .cloned()
                .and_then(|v| serde_json::from_value::<Viewport>(v).ok());
            if let Some(ref raw_vp) = res_vp {
                if raw_vp.width > 0 && raw_vp.height > 0 {
                    self.last_viewport
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(slot.to_string(), raw_vp.clone());
                }
            }
            let last = res_vp.or_else(|| self.current_viewport_opt(slot));
            let vp = resolve_slot_viewport(t.platform(), last.as_ref(), 0, 0);
            let elements_opt = res.get("elements").cloned().filter(|v| v.is_array());
            if let Some(elements_val) = elements_opt {
                let (norm_vals, ui_els) = normalize_snapshot_elements(&elements_val, t.platform());
                self.last_snapshot_elements
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(slot.to_string(), ui_els.clone());
                let obj = res.as_object_mut().unwrap();
                let need_platform = obj
                    .get("platform")
                    .and_then(Value::as_str)
                    .map(|s| s.is_empty())
                    .unwrap_or(true);
                if need_platform {
                    obj.insert("platform".into(), json!(t.platform()));
                }
                obj.insert("viewport".into(), serde_json::to_value(&vp).unwrap_or(json!({})));
                let count = norm_vals.len();
                obj.insert("count".into(), json!(count));
                obj.insert("elements".into(), Value::Array(norm_vals));
                if payload.get("diff").and_then(Value::as_bool) == Some(true) {
                    obj.insert("ui_diff".into(), compute_ui_diff(&prev_els, &ui_els));
                }
            } else if let Some(obj) = res.as_object_mut() {
                let need_platform = obj
                    .get("platform")
                    .and_then(Value::as_str)
                    .map(|s| s.is_empty())
                    .unwrap_or(true);
                if need_platform {
                    obj.insert("platform".into(), json!(t.platform()));
                }
                obj.insert("viewport".into(), serde_json::to_value(&vp).unwrap_or(json!({})));
            }
        } else if action == "foreground" && res.is_object() {
            let last = res
                .get("viewport")
                .and_then(|v| serde_json::from_value::<Viewport>(v.clone()).ok())
                .or_else(|| self.current_viewport_opt(slot));
            let vp = resolve_slot_viewport(t.platform(), last.as_ref(), 0, 0);
            normalize_foreground_value(&mut res, t.platform(), vp);
        } else if action == "apps" && res.is_object() {
            normalize_apps_value_opts(
                &mut res,
                t.platform(),
                payload_str(payload, "scope"),
                payload_str(payload, "filter"),
                payload_limit_usize(payload, 500),
            );
        } else if action == "processes" && res.is_object() {
            normalize_processes_value_opts(
                &mut res,
                t.platform(),
                payload_str(payload, "filter"),
                payload_limit_usize(payload, 500),
            );
        } else if action == "logs" && res.is_object() {
            normalize_logs_value_opts(
                &mut res,
                t.platform(),
                payload_str(payload, "filter"),
                payload_limit_usize(payload, 200),
            );
        } else if action == "network" && res.is_object() {
            normalize_network_value_opts(
                &mut res,
                t.platform(),
                payload_str(payload, "filter"),
                payload_limit_usize(payload, 500),
            );
        } else if action == "clipboard" && res.is_object() {
            normalize_clipboard_value(&mut res, t.platform());
        }

        if !observe_mode.is_empty() && res.get("ok").and_then(Value::as_bool) != Some(false) {
            let settle_start = now_ms();
            let max_settle = if payload.get("settle_ms").map(|v| !v.is_null()).unwrap_or(false) {
                payload_f64(payload, "settle_ms").unwrap_or(360.0).clamp(0.0, 5000.0) as u64
            } else {
                360
            };
            let mut after_hash = before_hash.clone();
            let mut changed = false;
            if max_settle > 0 {
                let deadline = settle_start + max_settle;
                let mut prev_poll = String::new();
                while now_ms() < deadline {
                    let rem = deadline.saturating_sub(now_ms());
                    let sleep_ms = rem.min(60).max(10);
                    tokio::time::sleep(Duration::from_millis(sleep_ms)).await;
                    let af = self
                        .capture_slot_frame(slot, "png", 0, 0, true, false, false, "auto")
                        .await
                        .ok();
                    let Some(af) = af else { break };
                    if af.frame_hash.is_empty() {
                        break;
                    }
                    after_hash = af.frame_hash.clone();
                    if !before_hash.is_empty() && after_hash != before_hash {
                        changed = true;
                    }
                    if changed && !prev_poll.is_empty() && prev_poll == after_hash {
                        break;
                    }
                    prev_poll = after_hash.clone();
                }
            } else if let Ok(af) = self
                .capture_slot_frame(slot, "png", 0, 0, true, false, false, "auto")
                .await
            {
                if !af.frame_hash.is_empty() {
                    after_hash = af.frame_hash.clone();
                    changed = !before_hash.is_empty() && after_hash != before_hash;
                }
            }
            let (after_snap_res, after_fg_res) = tokio::join!(
                async {
                    Box::pin(self.exec_slot_action_impl(slot, &json!({ "action": "snapshot", "max": 80 })))
                        .await
                        .ok()
                },
                async {
                    Box::pin(self.exec_slot_action_impl(slot, &json!({ "action": "foreground" })))
                        .await
                        .ok()
                }
            );
            let after_els = self
                .last_snapshot_elements
                .lock()
                .ok()
                .and_then(|m| m.get(slot).cloned())
                .unwrap_or_default();
            let ui_diff = compute_ui_diff(&prev_els, &after_els);
            let mut effect = Map::new();
            effect.insert("settled_ms".into(), json!(now_ms().saturating_sub(settle_start)));
            effect.insert("frame_changed".into(), json!(changed));
            effect.insert("before_hash".into(), json!(before_hash));
            effect.insert("after_hash".into(), json!(after_hash));
            if let Some(fg) = &after_fg_res {
                if fg.get("ok").and_then(Value::as_bool) != Some(false) {
                    effect.insert("foreground".into(), json!({
                        "app": fg.get("app").cloned().unwrap_or(json!("")),
                        "title": fg.get("title").cloned().unwrap_or(json!("")),
                        "bundle_id": fg.get("bundle_id").cloned().unwrap_or(json!(""))
                    }));
                }
            }
            effect.insert("ui_diff".into(), ui_diff);
            if observe_mode == "full" {
                if let Some(snap) = &after_snap_res {
                    if snap.get("ok").and_then(Value::as_bool) != Some(false) {
                        if let Some(els) = snap.get("elements") {
                            effect.insert("elements".into(), els.clone());
                        }
                        if let Some(s) = snap.get("snapshot") {
                            effect.insert("snapshot".into(), s.clone());
                        }
                    }
                }
            }
            if let Some(obj) = res.as_object_mut() {
                let ev = Value::Object(effect);
                obj.insert("effect".into(), ev.clone());
                obj.insert("observation".into(), ev);
            }
        }
        Ok(res)
    }

    async fn exec_batch_impl(self: &Arc<Self>, ops: &[Value]) -> Value {
        if ops.is_empty() || ops.len() > 32 {
            return json!({
                "ok": false, "status": 400, "error": "invalid_batch",
                "message": "batch ops must be an array of 1..32 items", "results": []
            });
        }
        let n = ops.len();
        let mut set: tokio::task::JoinSet<(usize, Value)> = tokio::task::JoinSet::new();
        for (idx, item) in ops.iter().enumerate() {
            let inner = self.clone();
            let item = item.clone();
            set.spawn(async move {
                let t0 = now_ms();
                let slot = payload_str(&item, "slot").trim().to_string();
                let action = payload_str(&item, "action");
                let op = payload_str(&item, "op");
                let is_screenshot = op == "screenshot" || action == "screenshot";
                let result = if is_screenshot {
                    let format = {
                        let f = payload_str(&item, "format");
                        if f.is_empty() { "png" } else { f }
                    };
                    let width = payload_f64(&item, "width").unwrap_or(0.0) as u32;
                    let height = payload_f64(&item, "height").unwrap_or(0.0) as u32;
                    let fresh = bool_flag(item.get("fresh"));
                    match inner
                        .capture_slot_frame(&slot, format, width, height, fresh, false, false, "auto")
                        .await
                    {
                        Ok(f) => json!({
                            "ok": true, "slot": slot, "op": "screenshot",
                            "format": f.format, "content_type": f.content_type,
                            "bytes": f.buffer.len(), "cached": f.cached,
                            "transport": f.transport, "ms": now_ms().saturating_sub(t0),
                            "data_base64": b64_encode(&f.buffer),
                        }),
                        Err(e) => json!({
                            "ok": false, "slot": slot, "op": "screenshot",
                            "ms": now_ms().saturating_sub(t0), "error": e.message,
                            "code": e.code
                        }),
                    }
                } else {
                    match inner.exec_slot_action_impl(&slot, &item).await {
                        Ok(out) => {
                            let ok = out.get("ok").and_then(Value::as_bool) != Some(false)
                                && out.get("verdict").and_then(Value::as_str) != Some("fail");
                            json!({
                                "ok": ok, "slot": slot,
                                "op": if action.is_empty() { "action" } else { action },
                                "ms": now_ms().saturating_sub(t0),
                                "result": out,
                            })
                        }
                        Err(e) => json!({
                            "ok": false, "slot": slot,
                            "op": if !op.is_empty() { op } else if !action.is_empty() { action } else { "unknown" },
                            "ms": now_ms().saturating_sub(t0),
                            "error": e.message, "code": e.code, "status": e.status,
                        }),
                    }
                };
                (idx, result)
            });
        }
        let mut results: Vec<Option<Value>> = vec![None; n];
        while let Some(joined) = set.join_next().await {
            if let Ok((idx, val)) = joined {
                if idx < n {
                    results[idx] = Some(val);
                }
            }
        }
        let final_results: Vec<Value> = results
            .into_iter()
            .enumerate()
            .map(|(i, r)| {
                r.unwrap_or_else(|| {
                    json!({
                        "ok": false,
                        "slot": payload_str(ops.get(i).unwrap_or(&Value::Null), "slot"),
                        "op": "unknown",
                        "error": "batch op task failed"
                    })
                })
            })
            .collect();
        let all_ok = final_results
            .iter()
            .all(|r| r.get("ok").and_then(Value::as_bool) == Some(true));
        json!({
            "ok": all_ok,
            "count": final_results.len(),
            "results": final_results
        })
    }
}

// ---------------------------------------------------------------------------
// Unified multi-OS RL VecEnv (backed by RlEnvStore / Cairn Z3)
// ---------------------------------------------------------------------------

fn default_rl_cfg() -> RlCfg {
    RlCfg {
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

fn merge_rl_cfg(base: Option<RlCfg>, opts: &Value) -> RlCfg {
    let mut cfg = base.unwrap_or_else(default_rl_cfg);
    if let Some(v) = opts.get("obs_mode").and_then(Value::as_str) {
        if !v.trim().is_empty() {
            cfg.obs_mode = v.trim().to_lowercase();
        }
    }
    if let Some(v) = opts.get("format").and_then(Value::as_str) {
        if !v.trim().is_empty() {
            cfg.format = v.trim().to_lowercase();
        }
    }
    if opts.get("width").is_some() {
        cfg.width = payload_f64(opts, "width").unwrap_or(0.0).max(0.0) as u32;
    }
    if opts.get("height").is_some() {
        cfg.height = payload_f64(opts, "height").unwrap_or(0.0).max(0.0) as u32;
    }
    if opts.get("som").is_some() {
        cfg.som = bool_flag(opts.get("som"));
    }
    if opts.get("max_steps").is_some() {
        let raw = payload_f64(opts, "max_steps").unwrap_or(30.0);
        let n = if raw == 0.0 { 30 } else { raw.trunc() as i64 };
        cfg.max_steps = n.clamp(1, 200) as i32;
    }
    if opts.get("max_stale_steps").is_some() {
        let raw = payload_f64(opts, "max_stale_steps").unwrap_or(6.0);
        let n = if raw == 0.0 { 6 } else { raw.trunc() as i64 };
        cfg.max_stale_steps = n.clamp(0, 50) as i32;
    }
    if opts.get("step_penalty").is_some() {
        if let Some(v) = payload_f64(opts, "step_penalty") {
            cfg.step_penalty = v;
        }
    }
    if opts.get("terminal_reward").is_some() {
        if let Some(v) = payload_f64(opts, "terminal_reward") {
            cfg.terminal_reward = v;
        }
    }
    if opts.get("max_elements").is_some() {
        cfg.max_elements = payload_f64(opts, "max_elements").unwrap_or(80.0).max(5.0) as usize;
    }
    if let Some(v) = opts.get("verify") {
        if v.is_object() {
            cfg.verify = Some(v.clone());
        } else if v.is_null() {
            cfg.verify = None;
        }
    }
    cfg
}

impl FleetInner {
    fn acquire_inflight(&self, slot: &str) -> Result<InFlightGuard<'_>, ApiError> {
        let mut set = self.rl_in_flight.lock().unwrap_or_else(|e| e.into_inner());
        if set.contains(slot) {
            return Err(
                ApiError::conflict("slot_busy", format!("RL slot busy: {slot}"))
                    .with_extra(json!({ "slot": slot })),
            );
        }
        set.insert(slot.to_string());
        Ok(InFlightGuard { set: &self.rl_in_flight, slot: slot.to_string() })
    }

    async fn observe_slot_inner(
        self: &Arc<Self>,
        slot: &str,
        cfg: &RlCfg,
        _binary_frame: bool,
    ) -> Result<Value, ApiError> {
        let mode = cfg.obs_mode.to_lowercase();
        let need_frame = matches!(mode.as_str(), "hybrid" | "vision" | "rgb888");
        let need_tree = matches!(mode.as_str(), "hybrid" | "tree");
        let frame_fmt = if mode == "rgb888" {
            "rgb888".to_string()
        } else if cfg.format.is_empty() {
            "png".to_string()
        } else {
            cfg.format.clone()
        };
        let max_el = cfg.max_elements.clamp(5, 200);
        let frame_fut = async {
            if need_frame {
                let f = self
                    .capture_slot_frame(slot, &frame_fmt, cfg.width, cfg.height, true, false, cfg.som, "auto")
                    .await?;
                Ok::<Option<FrameResult>, ApiError>(Some(f))
            } else {
                Ok(None)
            }
        };
        let snap_fut = async {
            if need_tree {
                Box::pin(self.exec_slot_action_impl(
                    slot,
                    &json!({ "action": "snapshot", "max": max_el }),
                ))
                .await
                .ok()
            } else {
                None
            }
        };
        let fg_fut = async {
            Box::pin(self.exec_slot_action_impl(slot, &json!({ "action": "foreground" })))
                .await
                .ok()
        };
        let (frame_res, snap_res, fg_res) = tokio::join!(frame_fut, snap_fut, fg_fut);
        let frame_res = frame_res?;
        let mut obs = Map::new();
        obs.insert("slot".into(), json!(slot));
        obs.insert("obs_mode".into(), json!(mode));
        let viewport_val = frame_res
            .as_ref()
            .and_then(|f| f.viewport.clone())
            .map(|v| serde_json::to_value(v).unwrap_or(Value::Null))
            .or_else(|| snap_res.as_ref().and_then(|s| s.get("viewport")).cloned());
        if let Some(vp) = viewport_val {
            obs.insert("viewport".into(), vp);
        }
        if let Some(f) = frame_res {
            obs.insert("frame_format".into(), json!(f.format));
            obs.insert("frame_width".into(), json!(f.width));
            obs.insert("frame_height".into(), json!(f.height));
            obs.insert("frame_hash".into(), json!(f.frame_hash));
            obs.insert("frame_base64".into(), json!(b64_encode(&f.buffer)));
        }
        let (els, el_count) = match snap_res.as_ref() {
            Some(s) if s.get("ok").and_then(Value::as_bool) == Some(true) => {
                let arr = s.get("elements").and_then(Value::as_array).cloned().unwrap_or_default();
                let n = arr.len();
                (Value::Array(arr), n)
            }
            _ => (Value::Array(Vec::new()), 0),
        };
        obs.insert("elements".into(), els);
        obs.insert("element_count".into(), json!(el_count));
        if let Some(fg) = fg_res {
            if fg.get("ok").and_then(Value::as_bool) == Some(true) {
                obs.insert("foreground".into(), json!({
                    "app": fg.get("app").cloned().unwrap_or(json!("")),
                    "title": fg.get("title").cloned().unwrap_or(json!("")),
                    "bundle_id": fg.get("bundle_id").cloned().unwrap_or(json!(""))
                }));
            }
        }
        Ok(Value::Object(obs))
    }

    async fn rl_reset_impl(
        self: &Arc<Self>,
        slot: &str,
        opts: &Value,
        binary_frame: bool,
    ) -> Result<Value, ApiError> {
        let s = slot.trim().to_string();
        let t = resolve_slot_target(&self.config, &s)?;
        if let Some(e) = remote_err_for_target(&t) {
            return Err(e);
        }
        let _guard = self.acquire_inflight(&s)?;
        let checkpoint = payload_str(opts, "checkpoint").trim().to_string();
        let mut restored: Option<Value> = None;
        if !checkpoint.is_empty() {
            let wait_ready = opts.get("wait_ready").and_then(Value::as_bool) != Some(false);
            restored = Some(
                Box::pin(self.exec_slot_action_impl(
                    &s,
                    &json!({
                        "action": "checkpoint", "subaction": "restore",
                        "name": checkpoint, "wait_ready": wait_ready
                    }),
                ))
                .await?,
            );
        }
        let mut baseline_val: Option<Value> = None;
        if opts.get("verify_baseline").and_then(Value::as_bool) != Some(false) {
            baseline_val = Box::pin(self.exec_slot_action_impl(
                &s,
                &json!({ "action": "baseline" }),
            ))
            .await
            .ok();
        }
        let cfg = merge_rl_cfg(None, opts);
        let obs = self.observe_slot_inner(&s, &cfg, binary_frame).await?;
        let baseline_captured = baseline_val
            .as_ref()
            .map(|b| b.get("ok").and_then(Value::as_bool) == Some(true))
            .unwrap_or(false);
        let baseline_struct = if baseline_captured {
            self.slot_baselines
                .lock()
                .ok()
                .and_then(|m| m.get(&s).cloned())
        } else {
            None
        };
        let episode_id = self.rl_store.reset_episode(
            &s,
            t.platform(),
            cfg.max_steps,
            &cfg.obs_mode,
            baseline_struct.clone(),
        );
        let last_hash = obs
            .get("frame_hash")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let rt = RlRuntime {
            episode_id: episode_id.clone(),
            slot: s.clone(),
            platform: t.platform().to_string(),
            cfg,
            step: 0,
            done: false,
            stale_steps: 0,
            last_frame_hash: last_hash,
            baseline: baseline_struct,
            trajectory: Vec::new(),
            max_trajectory_steps: 200,
        };
        self.rl_runtime
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(s.clone(), rt);
        let restored_checkpoint = if restored.is_some() { json!(checkpoint) } else { Value::Null };
        Ok(json!({
            "ok": true,
            "episode_id": episode_id,
            "slot": s,
            "platform": t.platform(),
            "step": 0,
            "done": false,
            "restored_checkpoint": restored_checkpoint,
            "baseline_captured": baseline_captured,
            "obs": obs
        }))
    }

    async fn rl_step_impl(
        self: &Arc<Self>,
        slot: &str,
        opts: &Value,
        binary_frame: bool,
    ) -> Result<Value, ApiError> {
        let s = slot.trim().to_string();
        let ep = self
            .rl_runtime
            .lock()
            .ok()
            .and_then(|m| m.get(&s).cloned())
            .ok_or_else(|| {
                ApiError::conflict(
                    "episode_not_started",
                    format!("episode not initialized for {s}; call reset first"),
                )
                .with_extra(json!({ "slot": s }))
            })?;
        if ep.done {
            return Err(
                ApiError::conflict("episode_done", format!("episode already done for {s}; call reset"))
                    .with_extra(json!({ "slot": s })),
            );
        }
        let _guard = self.acquire_inflight(&s)?;
        if let Err(e) = self.rl_store.check_step_allowed(&s) {
            return Err(match e.code.as_str() {
                "episode_done" => ApiError::conflict("episode_done", format!("episode already done for {s}; call reset"))
                    .with_extra(json!({ "slot": s })),
                "episode_not_reset" => ApiError::conflict(
                    "episode_not_started",
                    format!("episode not initialized for {s}; call reset first"),
                )
                .with_extra(json!({ "slot": s })),
                _ => e,
            });
        }
        let flat_opts = normalize_rl_step_payload(opts);
        let act_name = payload_str(&flat_opts, "action").trim().to_lowercase();
        if act_name.is_empty() {
            return Err(ApiError::bad_request("invalid_action", "RL step requires action"));
        }
        let agent_done = act_name == "done";
        let need_human = act_name == "need_human";
        let is_wait = act_name == "wait";
        let action_res = if !agent_done && !need_human && !is_wait {
            Box::pin(self.exec_slot_action_impl(&s, &flat_opts)).await?
        } else {
            if is_wait {
                if let Some(ms) = payload_f64(&flat_opts, "ms") {
                    if ms > 0.0 {
                        tokio::time::sleep(Duration::from_millis(ms.clamp(10.0, 3000.0) as u64)).await;
                    }
                }
            }
            json!({ "ok": true, "action": act_name })
        };
        let obs = self.observe_slot_inner(&s, &ep.cfg, binary_frame).await?;
        let hash = obs.get("frame_hash").and_then(Value::as_str).unwrap_or("").to_string();
        let mut stale_steps = ep.stale_steps;
        if !hash.is_empty() && !ep.last_frame_hash.is_empty() && hash == ep.last_frame_hash && !agent_done && !need_human {
            stale_steps += 1;
        } else {
            stale_steps = 0;
        }
        let last_hash = if hash.is_empty() { ep.last_frame_hash.clone() } else { hash.clone() };
        let mut verify_res: Option<Value> = None;
        let mut crash_detected = false;
        let mut anr_detected = false;
        let verify_cfg = flat_opts
            .get("verify")
            .filter(|v| v.is_object())
            .or_else(|| ep.cfg.verify.as_ref().filter(|v| v.is_object()));
        if agent_done {
            if let Some(vcfg) = verify_cfg {
                let mut vp = vcfg.as_object().cloned().unwrap_or_default();
                vp.insert("action".into(), json!("verify"));
                let vres = Box::pin(self.exec_slot_action_impl(&s, &Value::Object(vp))).await?;
                crash_detected = vres.get("delta_crashes").and_then(Value::as_i64).unwrap_or(0) > 0;
                anr_detected = vres.get("delta_anrs").and_then(Value::as_i64).unwrap_or(0) > 0;
                verify_res = Some(vres);
            }
        }
        let rec = self
            .rl_store
            .record_step(
                &s,
                &flat_opts,
                verify_res.as_ref(),
                json!({
                    "crash_detected": crash_detected,
                    "anr_detected": anr_detected,
                    "stale_steps": stale_steps,
                    "max_stale_steps": ep.cfg.max_stale_steps,
                }),
            )
            .map_err(|e| match e.code.as_str() {
                "episode_not_reset" => ApiError::conflict(
                    "episode_not_started",
                    format!("episode not initialized for {s}; call reset first"),
                )
                .with_extra(json!({ "slot": s })),
                "episode_done" => ApiError::conflict("episode_done", format!("episode already done for {s}; call reset"))
                    .with_extra(json!({ "slot": s })),
                _ => e,
            })?;
        let allow_terminal = rec
            .get("reward_breakdown")
            .and_then(|b| b.get("terminal_reward"))
            .and_then(Value::as_f64)
            .unwrap_or(0.0)
            > 0.5;
        let done = rec.get("done").and_then(Value::as_bool).unwrap_or(false);
        let truncated = rec.get("truncated").and_then(Value::as_bool).unwrap_or(false);
        let outcome = rec
            .get("outcome")
            .and_then(Value::as_str)
            .unwrap_or("continue")
            .to_string();
        let terminal_reward = if allow_terminal && outcome == "terminated_success" {
            ep.cfg.terminal_reward
        } else {
            0.0
        };
        let step_penalty = ep.cfg.step_penalty;
        let reward = ((terminal_reward + step_penalty) * 10_000.0).round() / 10_000.0;
        let step_num = rec
            .get("step")
            .and_then(Value::as_i64)
            .unwrap_or(ep.step as i64 + 1) as i32;
        {
            let mut map = self.rl_runtime.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(cur) = map.get_mut(&s) {
                cur.step = step_num;
                cur.done = done;
                cur.stale_steps = stale_steps;
                cur.last_frame_hash = last_hash.clone();
                if cur.trajectory.len() < cur.max_trajectory_steps {
                    cur.trajectory.push(json!({
                        "step": step_num,
                        "action": act_name,
                        "reward": reward,
                        "done": done,
                        "outcome": outcome,
                        "frame_hash": hash
                    }));
                }
            }
        }
        let mut info = Map::new();
        info.insert("action_result".into(), action_res);
        info.insert("stale_steps".into(), json!(stale_steps));
        info.insert("cairn_verified".into(), json!(true));
        info.insert(
            "reward_breakdown".into(),
            json!({ "step_penalty": step_penalty, "terminal_reward": terminal_reward }),
        );
        if let Some(v) = verify_res {
            info.insert("verify".into(), v);
        }
        let episode_id = rec
            .get("episode_id")
            .cloned()
            .unwrap_or_else(|| json!(ep.episode_id));
        Ok(json!({
            "ok": true,
            "episode_id": episode_id,
            "slot": s,
            "platform": ep.platform,
            "step": step_num,
            "reward": reward,
            "done": done,
            "truncated": truncated,
            "outcome": outcome,
            "obs": obs,
            "info": Value::Object(info)
        }))
    }

    async fn rl_observe_impl(
        self: &Arc<Self>,
        slot: &str,
        opts: &Value,
        binary_frame: bool,
    ) -> Result<Value, ApiError> {
        let s = slot.trim().to_string();
        let t = resolve_slot_target(&self.config, &s)?;
        if let Some(e) = remote_err_for_target(&t) {
            return Err(e);
        }
        let rt = self
            .rl_runtime
            .lock()
            .ok()
            .and_then(|m| m.get(&s).cloned());
        let (episode_id, step) = match &rt {
            Some(ep) => (ep.episode_id.clone(), ep.step),
            None => (String::new(), 0),
        };
        let cfg = merge_rl_cfg(rt.as_ref().map(|ep| ep.cfg.clone()), opts);
        let obs = self.observe_slot_inner(&s, &cfg, binary_frame).await?;
        Ok(json!({
            "ok": true,
            "slot": s,
            "platform": t.platform(),
            "episode_id": episode_id,
            "step": step,
            "obs": obs
        }))
    }

    async fn rl_batch_impl(
        self: &Arc<Self>,
        ops: &[Value],
        binary_frame: bool,
    ) -> Value {
        if ops.is_empty() || ops.len() > 32 {
            return json!({
                "ok": false, "status": 400, "error": "invalid_batch",
                "message": "RL batch ops must be an array of 1..32 items"
            });
        }
        let mut seen: HashSet<String> = HashSet::new();
        for item in ops {
            let s = payload_str(item, "slot").trim().to_string();
            if s.is_empty() {
                return json!({
                    "ok": false, "status": 400, "error": "invalid_slot",
                    "message": "each RL batch op requires slot"
                });
            }
            if !seen.insert(s.clone()) {
                return json!({
                    "ok": false, "status": 400, "error": "duplicate_slot_in_batch",
                    "message": format!("duplicate slot in batch: {s}"),
                    "slot": s
                });
            }
        }
        self.rl_batches.fetch_add(1, Ordering::Relaxed);
        let n = ops.len();
        let mut set: tokio::task::JoinSet<(usize, Value)> = tokio::task::JoinSet::new();
        for (idx, item) in ops.iter().enumerate() {
            let inner = self.clone();
            let item = item.clone();
            set.spawn(async move {
                let s = payload_str(&item, "slot").trim().to_string();
                let op_raw = payload_str(&item, "op");
                let op = if op_raw.is_empty() { "step".to_string() } else { op_raw.to_lowercase() };
                let res = match op.as_str() {
                    "reset" => inner.rl_reset_impl(&s, &item, binary_frame).await,
                    "observe" => inner.rl_observe_impl(&s, &item, binary_frame).await,
                    "step" => inner.rl_step_impl(&s, &item, binary_frame).await,
                    other => Err(ApiError::bad_request(
                        "invalid_action",
                        format!("unsupported RL batch op: {other}"),
                    )),
                };
                let val = match res {
                    Ok(v) => v,
                    Err(e) => {
                        let mut v = e.to_json();
                        if let Some(obj) = v.as_object_mut() {
                            obj.insert("slot".into(), json!(s));
                            obj.insert("op".into(), json!(op));
                            obj.insert("status".into(), json!(e.status));
                        }
                        v
                    }
                };
                (idx, val)
            });
        }
        let mut results: Vec<Option<Value>> = vec![None; n];
        while let Some(joined) = set.join_next().await {
            if let Ok((idx, val)) = joined {
                if idx < n {
                    results[idx] = Some(val);
                }
            }
        }
        let final_results: Vec<Value> = results
            .into_iter()
            .enumerate()
            .map(|(i, r)| {
                r.unwrap_or_else(|| {
                    json!({
                        "ok": false,
                        "slot": payload_str(ops.get(i).unwrap_or(&Value::Null), "slot"),
                        "op": "step",
                        "status": 500,
                        "error": "rl_error",
                        "message": "RL batch op task failed"
                    })
                })
            })
            .collect();
        let all_ok = final_results
            .iter()
            .all(|r| r.get("ok").and_then(Value::as_bool) == Some(true));
        json!({ "ok": all_ok, "count": final_results.len(), "results": final_results })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{AndroidProdSlot, Arm64RemoteConfig, LinuxVmConfig, X86SimHostConfig};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "ms_fleet_test_{tag}_{}_{}_{}",
            std::process::id(),
            n,
            nanos
        ));
        std::fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    fn test_config(tag: &str) -> FleetConfig {
        let dir = temp_dir(tag);
        let dir_s = dir.to_string_lossy().into_owned();
        FleetConfig {
            host_name: "test-host".into(),
            ssh_user: "tiger".into(),
            win_ssh_user: "Administrator".into(),
            vm_tools_dir: dir_s.clone(),
            key_path: dir.join("keys/vm_ed25519").to_string_lossy().into_owned(),
            leases_file: dir.join("state/leases.json").to_string_lossy().into_owned(),
            adb_bin: "adb".into(),
            mobile_sandbox_url: "http://127.0.0.1:1".into(),
            ios_host: X86SimHostConfig {
                ssh_port: 22213,
                hub_url: String::new(),
                hub_token: String::new(),
                hub_token_path: String::new(),
                pool: "ios".into(),
                env: HashMap::new(),
                slots: vec!["ios-1".into(), "ios-2".into(), "ios-3".into(), "ios-4".into()],
            },
            macos_host: X86SimHostConfig {
                ssh_port: 22214,
                hub_url: String::new(),
                hub_token: String::new(),
                hub_token_path: String::new(),
                pool: String::new(),
                env: HashMap::new(),
                slots: vec!["macos-1".into(), "macos-2".into()],
            },
            android_prod: vec![
                AndroidProdSlot {
                    slot: "android-u1".into(),
                    id: "u1".into(),
                    unit: "android-managed-u1.service".into(),
                    label: Some("MANAGED".into()),
                    os: "Android 15 Play".into(),
                    adb_port: 5564,
                    grpc_port: 8554,
                },
                AndroidProdSlot {
                    slot: "android-u2".into(),
                    id: "u2".into(),
                    unit: "android-managed-u2.service".into(),
                    label: Some("MANAGED".into()),
                    os: "Android 15 Play".into(),
                    adb_port: 5566,
                    grpc_port: 8556,
                },
            ],
            android_pool_slots: vec![1, 2, 3, 4],
            win11_vm_ids: vec![21, 22],
            linux_vms: vec![
                LinuxVmConfig { vmid: 11, slot: "linux-11".into(), os: "Debian 12 XFCE+KVM".into(), role: String::new() },
                LinuxVmConfig { vmid: 13, slot: "linux-13".into(), os: "Debian 13 iOS-Hub".into(), role: "HOSTS_4x_IOS27".into() },
                LinuxVmConfig { vmid: 14, slot: "linux-14".into(), os: "Debian 13 macOS-Hub".into(), role: "HOSTS_2x_MACOS27".into() },
            ],
            arm64_remote: vec![
                Arm64RemoteConfig {
                    slot: "arm64-1".into(),
                    host: "remote-arm64".into(),
                    unit: "remote-arm64:arm64-vm@1".into(),
                    endpoint: "remote-arm64:127.0.0.1:22301".into(),
                },
                Arm64RemoteConfig {
                    slot: "arm64-2".into(),
                    host: "remote-arm64".into(),
                    unit: "remote-arm64:arm64-vm@2".into(),
                    endpoint: "remote-arm64:127.0.0.1:22302".into(),
                },
            ],
            config_file: None,
        }
    }

    #[test]
    fn slot_target_resolution_all_five_os() {
        let cfg = test_config("resolve");
        match resolve_slot_target(&cfg, "android-u1").unwrap() {
            SlotTarget::Android { serial, grpc_port, .. } => {
                assert_eq!(serial, "emulator-5564");
                assert_eq!(grpc_port, 8554);
            }
            other => panic!("unexpected target: {other:?}"),
        }
        match resolve_slot_target(&cfg, "android-a1").unwrap() {
            SlotTarget::Android { serial, grpc_port, .. } => {
                assert_eq!(serial, "emulator-5570");
                assert_eq!(grpc_port, 8570);
            }
            other => panic!("unexpected target: {other:?}"),
        }
        match resolve_slot_target(&cfg, "ios-2").unwrap() {
            SlotTarget::Ios { phone, .. } => assert_eq!(phone, "ios-2"),
            other => panic!("unexpected target: {other:?}"),
        }
        match resolve_slot_target(&cfg, "macos-2").unwrap() {
            SlotTarget::MacOs { agent_port, host_ssh_port, .. } => {
                assert_eq!(agent_port, 17782);
                assert_eq!(host_ssh_port, 22214);
            }
            other => panic!("unexpected target: {other:?}"),
        }
        match resolve_slot_target(&cfg, "win11-21").unwrap() {
            SlotTarget::Windows { vmid, ssh_port, vnc_port, qmp_sock, .. } => {
                assert_eq!(vmid, 21);
                assert_eq!(ssh_port, 22221);
                assert_eq!(vnc_port, 5921);
                assert!(qmp_sock.ends_with("instances/vm-21/qmp.sock"));
            }
            other => panic!("unexpected target: {other:?}"),
        }
        match resolve_slot_target(&cfg, "linux-11").unwrap() {
            SlotTarget::Linux { vmid, ssh_port, is_host_vm, role, .. } => {
                assert_eq!(vmid, 11);
                assert_eq!(ssh_port, 22211);
                assert!(!is_host_vm);
                assert!(role.is_empty());
            }
            other => panic!("unexpected target: {other:?}"),
        }
        match resolve_slot_target(&cfg, "linux-13").unwrap() {
            SlotTarget::Linux { is_host_vm, role, .. } => {
                assert!(is_host_vm);
                assert_eq!(role, "HOSTS_4x_IOS27");
            }
            other => panic!("unexpected target: {other:?}"),
        }
        match resolve_slot_target(&cfg, "arm64-1").unwrap() {
            SlotTarget::Remote { host, endpoint, .. } => {
                assert_eq!(host, "remote-arm64");
                assert_eq!(endpoint, "remote-arm64:127.0.0.1:22301");
            }
            other => panic!("unexpected target: {other:?}"),
        }
        let unknown = resolve_slot_target(&cfg, "bogus-slot").unwrap_err();
        assert_eq!(unknown.status, 404);
        assert_eq!(unknown.code, "unknown_slot");
        let invalid = resolve_slot_target(&cfg, "../etc").unwrap_err();
        assert_eq!(invalid.status, 400);
        assert_eq!(invalid.code, "invalid_slot");
    }

    #[tokio::test]
    async fn host_vm_protected_403_on_linux_host_vms() {
        let cfg = test_config("hostvm");
        let mgr = VmFleetManager::new(cfg);
        for slot in ["linux-13", "linux-14"] {
            let err = mgr
                .exec_slot_action(slot, &json!({ "action": "exec", "command": "id" }))
                .await
                .unwrap_err();
            assert_eq!(err.status, 403, "slot {slot}");
            assert_eq!(err.code, "host_vm_protected");
            let extra = err.extra.expect("role extra");
            assert!(!extra["role"].as_str().unwrap_or("").is_empty());
        }
        let err = mgr
            .exec_slot_action("linux-13", &json!({
                "action": "file_push", "remote_path": "/tmp/x", "content_base64": "aGk="
            }))
            .await
            .unwrap_err();
        assert_eq!(err.status, 403);
        assert_eq!(err.code, "host_vm_protected");
    }

    #[tokio::test]
    async fn remote_slot_returns_501_not_directly_controlled() {
        let cfg = test_config("remote");
        let mgr = VmFleetManager::new(cfg);
        let err = mgr
            .exec_slot_action("arm64-1", &json!({ "action": "tap", "x": 10, "y": 20 }))
            .await
            .unwrap_err();
        assert_eq!(err.status, 501);
        assert_eq!(err.code, "remote_slot_not_directly_controlled");
        let extra = err.extra.expect("remote extra");
        assert_eq!(extra["host"], "remote-arm64");
        assert_eq!(extra["endpoint"], "remote-arm64:127.0.0.1:22301");

        let err2 = mgr
            .capture_slot_frame("arm64-1", "png", 0, 0, false, false, false, "auto")
            .await
            .unwrap_err();
        assert_eq!(err2.status, 501);
        assert_eq!(err2.code, "remote_slot_not_directly_controlled");

        let cap = mgr.get_capabilities(Some("arm64-1"));
        assert_eq!(cap["ok"], false);
        assert_eq!(cap["error"], "remote_slot_not_directly_controlled");
    }

    #[tokio::test]
    async fn path_outside_jail_rejected_403_on_file_push_and_record() {
        let cfg = test_config("jail");
        let mgr = VmFleetManager::new(cfg);
        // Absolute path outside files jail
        let err = mgr
            .exec_slot_action("win11-21", &json!({
                "action": "file_push",
                "remote_path": "C:\\Temp\\a.txt",
                "local_path": "/etc/passwd"
            }))
            .await
            .unwrap_err();
        assert_eq!(err.status, 403);
        assert_eq!(err.code, "path_outside_jail");

        // Relative traversal outside files jail
        let err2 = mgr
            .exec_slot_action("win11-21", &json!({
                "action": "file_push",
                "remote_path": "C:\\Temp\\a.txt",
                "local_path": "../escape.txt"
            }))
            .await
            .unwrap_err();
        assert_eq!(err2.status, 403);
        assert_eq!(err2.code, "path_outside_jail");

        // Record jail check must run BEFORE ffmpeg lookup
        let err3 = mgr
            .exec_slot_action("win11-21", &json!({
                "action": "record",
                "subaction": "start",
                "out": "/etc/evil.mp4"
            }))
            .await
            .unwrap_err();
        assert_eq!(err3.status, 403);
        assert_eq!(err3.code, "path_outside_jail");

        // Inside artifacts jail but wrong extension fails with 400 (not 403)
        let err4 = mgr
            .exec_slot_action("win11-21", &json!({
                "action": "record",
                "subaction": "start",
                "out": "wrong-ext.txt"
            }))
            .await
            .unwrap_err();
        assert_eq!(err4.status, 400);
        assert_eq!(err4.code, "invalid_path");
    }

    #[test]
    fn get_capabilities_covers_all_five_platforms() {
        let cfg = test_config("caps");
        let mgr = VmFleetManager::new(cfg);
        let all = mgr.get_capabilities(None);
        assert_eq!(all["ok"], true);
        for p in ["android", "ios", "macos", "windows", "linux"] {
            assert!(all["platforms"].get(p).is_some(), "missing platform {p}");
        }
        for (slot, platform) in [
            ("android-u1", "android"),
            ("ios-1", "ios"),
            ("macos-1", "macos"),
            ("win11-21", "windows"),
            ("linux-11", "linux"),
        ] {
            let v = mgr.get_capabilities(Some(slot));
            assert_eq!(v["ok"], true, "slot {slot}: {v}");
            assert_eq!(v["slot"], slot);
            assert_eq!(v["platform"], platform);
            assert_eq!(v["som"], true);
            assert_eq!(v["cairn_verify"], true);
            let actions = v["actions"].as_array().expect("actions array");
            assert!(actions.iter().any(|a| a == "screenshot"));
            assert!(actions.iter().any(|a| a == "snapshot"));
            assert!(v["viewport"]["width"].as_u64().unwrap_or(0) > 0);
        }
        let host = mgr.get_capabilities(Some("linux-13"));
        assert_eq!(host["is_host_vm"], true);
        assert_eq!(host["role"], "HOSTS_4x_IOS27");
        let non_host = mgr.get_capabilities(Some("linux-11"));
        assert_eq!(non_host["is_host_vm"], false);
    }

    #[tokio::test]
    async fn rl_batch_and_exec_batch_validation() {
        let cfg = test_config("batch");
        let mgr = VmFleetManager::new(cfg);

        let dup = mgr
            .rl_batch(
                &[
                    json!({ "slot": "android-a1", "op": "reset" }),
                    json!({ "slot": "android-a1", "op": "step", "action": "wait" }),
                ],
                false,
            )
            .await;
        assert_eq!(dup["ok"], false);
        assert_eq!(dup["status"], 400);
        assert_eq!(dup["error"], "duplicate_slot_in_batch");
        assert_eq!(dup["slot"], "android-a1");

        let empty = mgr.rl_batch(&[], false).await;
        assert_eq!(empty["ok"], false);
        assert_eq!(empty["status"], 400);
        assert_eq!(empty["error"], "invalid_batch");

        let missing = mgr
            .rl_batch(&[json!({ "slot": " ", "op": "reset" })], false)
            .await;
        assert_eq!(missing["ok"], false);
        assert_eq!(missing["error"], "invalid_slot");

        let too_many: Vec<Value> = (0..33)
            .map(|i| json!({ "slot": format!("android-a{i}") }))
            .collect();
        let many = mgr.rl_batch(&too_many, false).await;
        assert_eq!(many["ok"], false);
        assert_eq!(many["error"], "invalid_batch");

        let eb = mgr.exec_batch(&[]).await;
        assert_eq!(eb["ok"], false);
        assert_eq!(eb["error"], "invalid_batch");

        let bad_steps = mgr
            .exec_slot_action("win11-21", &json!({ "action": "batch", "steps": [] }))
            .await
            .unwrap_err();
        assert_eq!(bad_steps.status, 400);
        assert_eq!(bad_steps.code, "invalid_batch");

        let unknown = mgr
            .exec_slot_action("../etc", &json!({ "action": "snapshot" }))
            .await
            .unwrap_err();
        assert_eq!(unknown.status, 400);
        assert_eq!(unknown.code, "invalid_slot");

        let not_started = mgr
            .rl_step("android-a1", &json!({ "action": "wait", "ms": 10 }), false)
            .await
            .unwrap_err();
        assert_eq!(not_started.status, 409);
        assert_eq!(not_started.code, "episode_not_started");
    }

    #[tokio::test]
    async fn android_hotkey_rejects_unknown_and_unsupported_actions() {
        let cfg = test_config("hotkey");
        let mgr = VmFleetManager::new(cfg);
        let err = mgr
            .exec_slot_action("android-a1", &json!({ "action": "hotkey", "keys": "ctrl+shift+zzz" }))
            .await
            .unwrap_err();
        assert_eq!(err.status, 400);
        assert_eq!(err.code, "unsupported_hotkey");

        let err2 = mgr
            .exec_slot_action("win11-21", &json!({ "action": "format_disk" }))
            .await
            .unwrap_err();
        assert_eq!(err2.status, 400);
        assert_eq!(err2.code, "invalid_action");

        let err3 = mgr
            .exec_slot_action("ios-1", &json!({ "action": "exec", "command": "id" }))
            .await
            .unwrap_err();
        assert_eq!(err3.status, 400);
        assert_eq!(err3.code, "invalid_action");

        let err4 = mgr
            .exec_slot_action("android-a1", &json!({
                "action": "file_push",
                "remote_path": "/etc/passwd",
                "content_base64": "aGk="
            }))
            .await
            .unwrap_err();
        assert_eq!(err4.status, 400);
        assert_eq!(err4.code, "invalid_path");
    }

    #[test]
    fn x86_target_not_found_and_busy_cpu_threshold_invariants() {
        assert!(is_x86_target_not_found_error(
            "nothing on screen matches \"MissingBtn\" (the home screen shows Page 1 of 2)"
        ));
        assert!(is_x86_target_not_found_error("No element matches target"));
        assert!(!is_x86_target_not_found_error("hub connection refused"));
        assert_eq!(BUSY_CPU_THRESHOLD_PCT, 120.0);
        assert_eq!(STATUS_MAX_STALE_MS, 30_000);
    }

    #[test]
    fn parse_x86_logs_and_snapshot_foreground_normalization() {
        let raw_envelope = r#"{"log":"== com.apple.Preferences\n\nline one\nline two\nline three","phone":"ios-1","schema":1}"#;
        let entries = parse_x86_logs_entries(raw_envelope, 2);
        assert_eq!(entries, vec!["line two".to_string(), "line three".to_string()]);

        let raw_els = json!([
            {"ref": "@e1", "role": "window", "name": "Desktop", "x": 0, "y": 0, "w": 1920, "h": 1080},
            {"ref": "@e2", "role": "window", "name": "xfce4-panel", "x": -9999, "y": -9999, "w": 306, "h": 3},
            {"ref": "@e3", "role": "window", "name": "zero", "bounds": [10, 10, 10, 10]}
        ]);
        let (norm, ui) = normalize_snapshot_elements(&raw_els, "linux");
        assert_eq!(norm.len(), 1);
        assert_eq!(ui.len(), 1);
        assert_eq!(ui[0].name, "Desktop");

        let mut win_idle = json!({"ok": true, "hwnd": 0, "pid": 0, "process": "", "title": ""});
        normalize_foreground_value(
            &mut win_idle,
            "windows",
            Viewport { width: 1920, height: 1080, unit: "px".into(), scale: 1.0 },
        );
        assert_eq!(win_idle["app"], "explorer");
        assert_eq!(win_idle["title"], "Desktop");

        // iOS foreground must keep clean app title instead of raw snapshot banner header.
        let mut ios_fg = json!({
            "ok": true,
            "phone": "ios-1",
            "app": "com.apple.springboard",
            "bundle_id": "com.apple.springboard",
            "header": "device ios-1 · 402x874 pt · front com.apple.springboard"
        });
        normalize_foreground_value(
            &mut ios_fg,
            "ios",
            Viewport { width: 402, height: 874, unit: "pt".into(), scale: 2.0 },
        );
        assert_eq!(ios_fg["title"], "com.apple.springboard");
        assert_eq!(ios_fg["header"], "device ios-1 · 402x874 pt · front com.apple.springboard");

        // 5-OS apps contract: every platform exposes platform, apps[], and count without dropping native fields.
        let mut android_apps = json!({"ok": true, "platform": "android", "count": 2, "packages": ["com.a", "com.b"]});
        normalize_apps_value(&mut android_apps, "android");
        assert_eq!(android_apps["count"], 2);
        assert_eq!(android_apps["packages"].as_array().unwrap().len(), 2);
        assert_eq!(android_apps["apps"][0]["package"], "com.a");

        let mut ios_apps = json!({"ok": true, "phone": "ios-1", "count": 1, "apps": [{"name": "Settings"}]});
        normalize_apps_value(&mut ios_apps, "ios");
        assert_eq!(ios_apps["platform"], "ios");
        assert_eq!(ios_apps["count"], 1);

        let mut win_apps = json!({"ok": true, "gui": [{"name": "explorer", "pid": 42}], "gui_count": 1, "top": [{"name": "svchost", "pid": 1}]});
        normalize_apps_value(&mut win_apps, "windows");
        assert_eq!(win_apps["platform"], "windows");
        assert_eq!(win_apps["count"], 1);
        assert_eq!(win_apps["apps"][0]["name"], "explorer");
        assert_eq!(win_apps["gui_count"], 1);

        let mut linux_apps = json!({"ok": true, "top": [{"name": "xfdesktop", "pid": 735}, {"name": "Xorg", "pid": 601}]});
        normalize_apps_value(&mut linux_apps, "linux");
        assert_eq!(linux_apps["platform"], "linux");
        assert_eq!(linux_apps["count"], 2);
        assert_eq!(linux_apps["apps"][0]["name"], "xfdesktop");

        // 5-OS processes contract: Windows/Linux merge gui+top+windows with pid dedup, iOS gains platform.
        let mut win_procs = json!({
            "ok": true,
            "gui": [{"pid": 9001, "name": "notepad", "title": "Untitled"}, {"pid": 6520, "name": "explorer", "title": "Program Manager"}],
            "gui_count": 2,
            "top": [{"pid": 6520, "name": "explorer", "title": ""}, {"pid": 3416, "name": "svchost", "title": ""}]
        });
        normalize_processes_value(&mut win_procs, "windows");
        assert_eq!(win_procs["platform"], "windows");
        assert_eq!(win_procs["count"], 3);
        assert_eq!(win_procs["processes"][0]["name"], "notepad");
        assert_eq!(win_procs["processes"][1]["title"], "Program Manager");
        assert_eq!(win_procs["gui_count"], 2);

        let mut linux_procs = json!({
            "ok": true,
            "top": [{"pid": 601, "name": "Xorg"}],
            "windows": [{"pid": 601, "title": "Desktop"}, {"pid": 4242, "title": "Mousepad", "wm_class": "mousepad"}]
        });
        normalize_processes_value(&mut linux_procs, "linux");
        assert_eq!(linux_procs["platform"], "linux");
        assert_eq!(linux_procs["count"], 2);
        assert_eq!(linux_procs["processes"][1]["wm_class"], "mousepad");

        // 5-OS logs contract: iOS computes numeric crashes & platform, and count always reconciles with entries.len().
        let mut ios_logs = json!({
            "ok": true,
            "phone": "ios-1",
            "count": 2,
            "entries": ["info startup", "Exception Type: EXC_BAD_ACCESS (SIGSEGV)"]
        });
        normalize_logs_value(&mut ios_logs, "ios");
        assert_eq!(ios_logs["platform"], "ios");
        assert_eq!(ios_logs["crashes"], 1);
        assert_eq!(ios_logs["count"], 2);

        let mut linux_stale_count_logs = json!({
            "ok": true,
            "count": 45,
            "crashes": 0,
            "entries": ["2027-01-02T07:00:00Z ok", "2027-01-02T07:01:00Z done"]
        });
        normalize_logs_value(&mut linux_stale_count_logs, "linux");
        assert_eq!(linux_stale_count_logs["platform"], "linux");
        assert_eq!(linux_stale_count_logs["count"], 2);

        // 5-OS network contract: Windows parses PowerShell JSON string (array & single object), Linux splits lines, iOS empty notice -> [].
        let mut win_net = json!({"ok": true, "platform": "windows", "connections": "[{\"LocalPort\":49678,\"RemotePort\":443}]"});
        normalize_network_value(&mut win_net, "windows");
        assert_eq!(win_net["count"], 1);
        assert_eq!(win_net["connections"][0]["RemotePort"], 443);

        let mut win_net_single = json!({"ok": true, "connections": "{\"LocalPort\":1234,\"RemotePort\":80}"});
        normalize_network_value(&mut win_net_single, "windows");
        assert_eq!(win_net_single["platform"], "windows");
        assert_eq!(win_net_single["count"], 1);
        assert_eq!(win_net_single["connections"][0]["LocalPort"], 1234);

        let mut ios_net = json!({"ok": true, "phone": "ios-1", "output": "no requests (capture is off: net_capture)"});
        normalize_network_value(&mut ios_net, "ios");
        assert_eq!(ios_net["platform"], "ios");
        assert_eq!(ios_net["count"], 0);
        assert_eq!(ios_net["connections"].as_array().unwrap().len(), 0);
        assert!(ios_net["output"].as_str().unwrap().starts_with("no requests"));

        let mut linux_net = json!({"ok": true, "connections": "0 0 10.0.2.15:17711 10.0.2.2:55794\n0 0 10.0.2.15:22 10.0.2.2:41000"});
        normalize_network_value(&mut linux_net, "linux");
        assert_eq!(linux_net["platform"], "linux");
        assert_eq!(linux_net["count"], 2);

        let mut clip = json!({"ok": true, "text": "hello"});
        normalize_clipboard_value(&mut clip, "macos");
        assert_eq!(clip["platform"], "macos");
        assert_eq!(resolve_clipboard_op("", "", &json!({"operation": "get", "text": "ignored"})), "get");
        assert_eq!(resolve_clipboard_op("", "", &json!({"operation": "set", "text": "hi"})), "set");
    }

    #[tokio::test]
    async fn status_cache_recomputes_when_older_than_max_stale() {
        let cfg = test_config("stale-cache");
        let mgr = VmFleetManager::new(cfg);
        let stale_report = FleetStatusReport {
            ok: true,
            timestamp: "2020-01-01T00:00:00Z".into(),
            leases_file: mgr.config().leases_file.clone(),
            platforms: VM_PLATFORMS.iter().map(|s| s.to_string()).collect(),
            summary: HashMap::new(),
            total: 0,
            slots: Vec::new(),
            cached: false,
            transports: json!({}),
        };
        {
            let mut cache = mgr.inner.status_cache.lock().unwrap();
            *cache = Some(CachedStatus {
                report: stale_report.clone(),
                at_ms: now_ms().saturating_sub(STATUS_MAX_STALE_MS + 5_000),
            });
        }
        let fresh = mgr.get_fleet_status(false).await;
        assert!(!fresh.cached, "cache older than STATUS_MAX_STALE_MS must refresh synchronously");
        assert_ne!(fresh.timestamp, "2020-01-01T00:00:00Z");

        // Within SWR window (<= STATUS_MAX_STALE_MS), cached report is still served immediately.
        let cached = mgr.get_fleet_status(false).await;
        assert!(cached.cached);
    }

    #[test]
    fn cairn_dual_runtime_fleet_and_lease_boundaries() {
        use crate::cairn_verified::{
            mobile_sandbox_decide_lease_access, mobile_sandbox_decide_lease_claim,
            mobile_sandbox_decide_lease_release, MobileSandboxLeaseAccessDecision,
            MobileSandboxLeaseClaimStatus, MobileSandboxLeaseReleaseDecision,
        };
        assert_eq!(
            mobile_sandbox_classify_slot_usage(true, false, false, 0, 1199),
            MobileSandboxSlotUsageClass::Idle
        );
        assert_eq!(
            mobile_sandbox_classify_slot_usage(true, false, false, 0, 1200),
            MobileSandboxSlotUsageClass::BusyCpu
        );
        assert_eq!(
            mobile_sandbox_decide_status_cache(true, 30_000, false, 2_500, 30_000),
            MobileSandboxStatusCacheDecision::StaleWhileRevalidate
        );
        assert_eq!(
            mobile_sandbox_decide_status_cache(true, 30_001, false, 2_500, 30_000),
            MobileSandboxStatusCacheDecision::SyncRefresh
        );
        let c = mobile_sandbox_decide_lease_claim(false, false, false, 99_999);
        assert_eq!(c.status, MobileSandboxLeaseClaimStatus::AllowClaim);
        assert_eq!(c.clamped_ttl_min, 1_440);
        assert_eq!(
            mobile_sandbox_decide_lease_release(true, false, false, false),
            MobileSandboxLeaseReleaseDecision::RejectOwnerRequired
        );
        assert_eq!(
            mobile_sandbox_decide_lease_access(true, true, false),
            MobileSandboxLeaseAccessDecision::DenyClaimed
        );
    }

    #[test]
    fn android_logcat_banners_ios_bundle_resolution_and_nested_rl_step() {
        let raw = "--------- beginning of main\n01-02 10:00:01 I/A: one\n--------- beginning of system\n01-02 10:00:02 I/B: two\n01-02 10:00:03 I/C: three\n";
        assert_eq!(
            parse_android_logcat_entries(raw, 2),
            vec!["01-02 10:00:02 I/B: two".to_string(), "01-02 10:00:03 I/C: three".to_string()]
        );

        let safari_base = SlotBaseline {
            slot: "ios-1".into(),
            platform: "ios".into(),
            captured_at: "2027-01-02T00:00:00Z".into(),
            frame_hash: "h".into(),
            crash_count: 0,
            anr_count: 0,
            foreground: json!({ "app": "Safari", "bundle_id": "com.apple.mobilesafari" }),
        };
        assert_eq!(resolve_log_bundle_id("ios", &json!({}), Some(&safari_base)), "com.apple.mobilesafari");
        assert_eq!(
            resolve_log_bundle_id("ios", &json!({ "bundle_id": "com.thinkseek.pa" }), Some(&safari_base)),
            "com.thinkseek.pa"
        );
        let springboard_base = SlotBaseline {
            foreground: json!({ "app": "SpringBoard", "bundle_id": "com.apple.springboard" }),
            ..safari_base.clone()
        };
        assert_eq!(resolve_log_bundle_id("ios", &json!({}), Some(&springboard_base)), "");
        assert_eq!(resolve_log_bundle_id("android", &json!({}), Some(&safari_base)), "");

        let nested = normalize_rl_step_payload(&json!({
            "slot": "linux-11",
            "action": { "action": "tap", "x": 12, "y": 34 },
            "verify": { "require_no_crash": true }
        }));
        assert_eq!(nested["action"], "tap");
        assert_eq!(nested["x"], 12);
        assert_eq!(nested["y"], 34);
        assert_eq!(nested["verify"]["require_no_crash"], true);

        let nested_type = normalize_rl_step_payload(&json!({ "action": { "type": "wait", "ms": 25 } }));
        assert_eq!(nested_type["action"], "wait");
        assert_eq!(nested_type["ms"], 25);
    }

    #[test]
    fn empty_base64_agent_status_propagation_and_sqlite_json_array_parsing() {
        assert_eq!(b64_decode(""), Some(Vec::new()));
        assert_eq!(b64_decode("   \n "), Some(Vec::new()));
        assert_eq!(b64_decode("aGk="), Some(b"hi".to_vec()));
        assert_eq!(b64_decode("!!!invalid!!!"), None);

        let mut err_val = json!({ "ok": false, "error": "file_not_found" });
        annotate_agent_response(&mut err_val, "win-agent-http", 404);
        assert_eq!(err_val["status"], 404);
        assert_eq!(err_val["transport"], "win-agent-http");

        let mut ok_val = json!({ "ok": true });
        annotate_agent_response(&mut ok_val, "linux-agent-http", 200);
        assert!(ok_val.get("status").is_none());

        let (arr_rows, arr_cnt) = parse_sqlite_stdout(r#"[{"k":"ok_nonce_42"},{"k":"second"}]"#);
        assert_eq!(arr_cnt, 2);
        assert!(arr_rows.to_string().contains("ok_nonce_42"));

        let (empty_rows, empty_cnt) = parse_sqlite_stdout("");
        assert_eq!(empty_cnt, 0);
        assert_eq!(empty_rows, json!([]));
    }

    #[test]
    fn cross_os_logs_network_apps_processes_filters_and_limits() {
        // 1. Logs filter matches strings and Windows event objects, slices tail to limit, and updates crashes.
        let mut win_logs = json!({
            "ok": true,
            "crashes": 2,
            "entries": [
                {"id": 1, "level": "Warning", "message": "NtpClient timeout"},
                {"id": 2, "level": "Error", "message": "Faulting application MyApp.exe"},
                {"id": 3, "level": "Info", "message": "MyApp heartbeat"},
                {"id": 4, "level": "Info", "message": "MyApp ready"}
            ]
        });
        normalize_logs_value_opts(&mut win_logs, "windows", "myapp", Some(2));
        assert_eq!(win_logs["count"], 2);
        assert_eq!(win_logs["filter"], "myapp");
        assert_eq!(win_logs["crashes"], 0);
        assert_eq!(win_logs["entries"][0]["id"], 3);
        assert_eq!(win_logs["entries"][1]["id"], 4);

        let mut miss_logs = json!({
            "ok": true,
            "crashes": 1,
            "entries": ["01-02 10:00:01 E/Foo: FATAL EXCEPTION"]
        });
        normalize_logs_value_opts(&mut miss_logs, "android", "__never_match__", Some(5));
        assert_eq!(miss_logs["count"], 0);
        assert_eq!(miss_logs["crashes"], 0);

        // 2. Network filter + limit preserves total when truncated.
        let mut net = json!({
            "ok": true,
            "connections": [
                {"LocalPort": 1, "RemotePort": 443},
                {"LocalPort": 2, "RemotePort": 80},
                {"LocalPort": 3, "RemotePort": 443},
                {"LocalPort": 4, "RemotePort": 443}
            ]
        });
        normalize_network_value_opts(&mut net, "windows", "443", Some(2));
        assert_eq!(net["count"], 2);
        assert_eq!(net["total"], 3);
        assert_eq!(net["filter"], "443");

        // 3. Apps scope on iOS/macOS/Windows + filter across OSes.
        let mut ios_apps = json!({
            "ok": true,
            "apps": [
                {"bundle_id": "com.apple.mobilesafari", "kind": "System", "name": "Safari"},
                {"bundle_id": "com.example.demo", "kind": "User", "name": "Demo"}
            ]
        });
        normalize_apps_value_opts(&mut ios_apps, "ios", "third-party", "", None);
        assert_eq!(ios_apps["count"], 1);
        assert_eq!(ios_apps["scope"], "third-party");
        assert_eq!(ios_apps["apps"][0]["bundle_id"], "com.example.demo");

        let mut mac_apps = json!({
            "ok": true,
            "apps": [
                {"bundle_id": "com.apple.finder", "path": "/System/Library/CoreServices/Finder.app", "name": "Finder"},
                {"bundle_id": "com.example.tool", "path": "/Applications/Tool.app", "name": "Tool"}
            ]
        });
        normalize_apps_value_opts(&mut mac_apps, "macos", "third-party", "tool", None);
        assert_eq!(mac_apps["count"], 1);
        assert_eq!(mac_apps["apps"][0]["name"], "Tool");

        // 4. Processes filter + limit.
        let mut procs = json!({
            "ok": true,
            "processes": [
                {"pid": 1, "name": "chromium"},
                {"pid": 2, "name": "xfdesktop"},
                {"pid": 3, "name": "chromium-helper"}
            ]
        });
        normalize_processes_value_opts(&mut procs, "linux", "chromium", Some(1));
        assert_eq!(procs["count"], 1);
        assert_eq!(procs["total"], 2);
        assert_eq!(procs["processes"][0]["pid"], 1);
    }
}
