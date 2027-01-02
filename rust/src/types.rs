use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const VM_PLATFORMS: [&str; 5] = ["android", "ios", "macos", "windows", "linux"];
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn now_iso() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_unix_iso(secs)
}

pub fn format_unix_iso(secs: u64) -> String {
    // Civil date conversion (Howard Hinnant algorithm) — zero external deps.
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let h = rem / 3600;
    let m = (rem % 3600) / 60;
    let s = rem % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = if mo <= 2 { y + 1 } else { y };
    format!("{yr:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

pub fn default_vm_tools_dir() -> PathBuf {
    if let Ok(v) = env::var("MOBILE_SANDBOX_VM_TOOLS_DIR") {
        if !v.trim().is_empty() {
            return PathBuf::from(v.trim());
        }
    }
    let legacy = PathBuf::from("/data01/vm-tools");
    if legacy.exists() {
        return legacy;
    }
    let home = env::var("HOME").unwrap_or_else(|_| "/tmp".into());
    PathBuf::from(home).join(".mobile-sandbox")
}

pub fn default_hostname() -> String {
    if let Ok(v) = env::var("MOBILE_SANDBOX_HOST_NAME") {
        if !v.trim().is_empty() {
            return v.trim().to_string();
        }
    }
    fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "localhost".into())
}

pub fn default_username() -> String {
    env::var("MOBILE_SANDBOX_SSH_USER")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| env::var("USER").ok().filter(|s| !s.trim().is_empty()))
        .unwrap_or_else(|| "user".into())
}

pub fn find_adb_bin() -> String {
    for var in ["MOBILE_SANDBOX_ADB", "MOBILE_SANDBOX_ADB_BIN", "PA_ADB_BIN"] {
        if let Ok(v) = env::var(var) {
            if !v.trim().is_empty() && Path::new(v.trim()).exists() {
                return v.trim().to_string();
            }
        }
    }
    let mut candidates = vec![PathBuf::from("/data01/android-dev/sdk/platform-tools/adb")];
    for var in ["ANDROID_HOME", "ANDROID_SDK_ROOT"] {
        if let Ok(v) = env::var(var) {
            if !v.trim().is_empty() {
                candidates.push(PathBuf::from(v.trim()).join("platform-tools/adb"));
            }
        }
    }
    for c in candidates {
        if c.exists() {
            return c.to_string_lossy().into_owned();
        }
    }
    "adb".into()
}

pub fn read_agent_token(vm_tools_dir: &Path) -> String {
    if let Ok(v) = env::var("MOBILE_SANDBOX_AGENT_TOKEN") {
        if !v.trim().is_empty() {
            return v.trim().to_string();
        }
    }
    let p = vm_tools_dir.join("keys/vm-agent-token.txt");
    fs::read_to_string(p)
        .ok()
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AndroidProdSlot {
    pub slot: String,
    pub id: String,
    pub unit: String,
    #[serde(default)]
    pub label: Option<String>,
    pub os: String,
    pub adb_port: u16,
    pub grpc_port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinuxVmConfig {
    pub vmid: u16,
    pub slot: String,
    pub os: String,
    #[serde(default)]
    pub role: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Arm64RemoteConfig {
    pub slot: String,
    pub host: String,
    pub unit: String,
    pub endpoint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct X86SimHostConfig {
    #[serde(default)]
    pub ssh_port: u16,
    #[serde(default)]
    pub hub_url: String,
    #[serde(default)]
    pub hub_token: String,
    #[serde(default)]
    pub hub_token_path: String,
    #[serde(default)]
    pub pool: String,
    #[serde(default)]
    pub env: HashMap<String, String>,
    #[serde(default)]
    pub slots: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FleetConfig {
    pub host_name: String,
    pub ssh_user: String,
    pub win_ssh_user: String,
    pub vm_tools_dir: String,
    pub key_path: String,
    pub leases_file: String,
    pub adb_bin: String,
    pub mobile_sandbox_url: String,
    pub ios_host: X86SimHostConfig,
    pub macos_host: X86SimHostConfig,
    pub android_prod: Vec<AndroidProdSlot>,
    pub android_pool_slots: Vec<u16>,
    pub win11_vm_ids: Vec<u16>,
    pub linux_vms: Vec<LinuxVmConfig>,
    pub arm64_remote: Vec<Arm64RemoteConfig>,
    #[serde(default)]
    pub config_file: Option<String>,
}

impl FleetConfig {
    pub fn load(vm_tools_override: Option<&Path>, fleet_config_override: Option<&Path>) -> Self {
        let base_dir = vm_tools_override
            .map(|p| p.to_path_buf())
            .unwrap_or_else(default_vm_tools_dir);
        let env_cfg = env::var("MOBILE_SANDBOX_FLEET_CONFIG")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from);
        let auto_cfg = base_dir.join("fleet.json");
        let resolved_cfg = fleet_config_override
            .map(|p| p.to_path_buf())
            .or(env_cfg)
            .or_else(|| if auto_cfg.exists() { Some(auto_cfg) } else { None });

        let ext: Value = resolved_cfg
            .as_ref()
            .and_then(|p| fs::read_to_string(p).ok())
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_else(|| json!({}));

        let eff_dir = ext
            .get("vmToolsDir")
            .and_then(|v| v.as_str())
            .map(PathBuf::from)
            .unwrap_or_else(|| base_dir.clone());
        let eff_dir_s = eff_dir.to_string_lossy().into_owned();

        let host_name = ext
            .get("hostName")
            .and_then(|v| v.as_str())
            .map(String::from)
            .unwrap_or_else(default_hostname);
        let ssh_user = ext
            .get("sshUser")
            .and_then(|v| v.as_str())
            .map(String::from)
            .unwrap_or_else(default_username);
        let win_ssh_user = ext
            .get("winSshUser")
            .and_then(|v| v.as_str())
            .map(String::from)
            .or_else(|| env::var("MOBILE_SANDBOX_WIN_SSH_USER").ok())
            .unwrap_or_else(|| "Administrator".into());

        let key_path = ext
            .get("keyPath")
            .and_then(|v| v.as_str())
            .map(String::from)
            .unwrap_or_else(|| eff_dir.join("keys/vm_ed25519").to_string_lossy().into_owned());
        let leases_file = ext
            .get("leasesFile")
            .and_then(|v| v.as_str())
            .map(String::from)
            .unwrap_or_else(|| eff_dir.join("state/leases.json").to_string_lossy().into_owned());
        let adb_bin = ext
            .get("adbBin")
            .and_then(|v| v.as_str())
            .map(String::from)
            .unwrap_or_else(find_adb_bin);
        let mobile_sandbox_url = ext
            .get("mobileSandboxUrl")
            .and_then(|v| v.as_str())
            .map(String::from)
            .or_else(|| env::var("MOBILE_SANDBOX_URL").ok())
            .unwrap_or_else(|| "http://127.0.0.1:8796".into());

        let mut ios_host = X86SimHostConfig {
            ssh_port: 22213,
            hub_url: env::var("MOBILE_SANDBOX_IOS_HUB_URL").unwrap_or_else(|_| "http://127.0.0.1:7380".into()),
            hub_token: env::var("MOBILE_SANDBOX_IOS_HUB_TOKEN").unwrap_or_default(),
            hub_token_path: eff_dir.join("keys/x86sim-ios-hub.txt").to_string_lossy().into_owned(),
            pool: "ios".into(),
            env: HashMap::new(),
            slots: vec!["ios-1".into(), "ios-2".into(), "ios-3".into(), "ios-4".into()],
        };
        if let Some(v) = ext.get("iosHost") {
            merge_x86sim_host(&mut ios_host, v);
        }

        let mut mac_env = HashMap::new();
        mac_env.insert("X86SIM_RETAIL_GPU".into(), "1".into());
        let mut macos_host = X86SimHostConfig {
            ssh_port: 22214,
            hub_url: env::var("MOBILE_SANDBOX_MACOS_HUB_URL").unwrap_or_else(|_| "http://127.0.0.1:7381".into()),
            hub_token: env::var("MOBILE_SANDBOX_MACOS_HUB_TOKEN").unwrap_or_default(),
            hub_token_path: eff_dir.join("keys/x86sim-macos-hub.txt").to_string_lossy().into_owned(),
            pool: String::new(),
            env: mac_env,
            slots: vec!["macos-1".into(), "macos-2".into()],
        };
        if let Some(v) = ext.get("macosHost") {
            merge_x86sim_host(&mut macos_host, v);
        }

        let android_prod: Vec<AndroidProdSlot> = ext
            .get("androidProd")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_else(|| {
                vec![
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
                ]
            });

        let android_pool_slots: Vec<u16> = ext
            .get("androidPoolSlots")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_else(|| vec![1, 2, 3, 4]);

        let win11_vm_ids: Vec<u16> = ext
            .get("win11VmIds")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_else(|| vec![21, 22]);

        let linux_vms: Vec<LinuxVmConfig> = ext
            .get("linuxVms")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_else(|| {
                vec![
                    LinuxVmConfig { vmid: 11, slot: "linux-11".into(), os: "Debian 12 XFCE+KVM".into(), role: String::new() },
                    LinuxVmConfig { vmid: 13, slot: "linux-13".into(), os: "Debian 13 iOS-Hub".into(), role: "HOSTS_4x_IOS27".into() },
                    LinuxVmConfig { vmid: 14, slot: "linux-14".into(), os: "Debian 13 macOS-Hub".into(), role: "HOSTS_2x_MACOS27".into() },
                ]
            });

        let arm64_remote: Vec<Arm64RemoteConfig> = ext
            .get("arm64Remote")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_else(|| {
                vec![
                    Arm64RemoteConfig { slot: "arm64-1".into(), host: "remote-arm64".into(), unit: "remote-arm64:arm64-vm@1".into(), endpoint: "remote-arm64:127.0.0.1:22301".into() },
                    Arm64RemoteConfig { slot: "arm64-2".into(), host: "remote-arm64".into(), unit: "remote-arm64:arm64-vm@2".into(), endpoint: "remote-arm64:127.0.0.1:22302".into() },
                ]
            });

        Self {
            host_name,
            ssh_user,
            win_ssh_user,
            vm_tools_dir: eff_dir_s,
            key_path,
            leases_file,
            adb_bin,
            mobile_sandbox_url,
            ios_host,
            macos_host,
            android_prod,
            android_pool_slots,
            win11_vm_ids,
            linux_vms,
            arm64_remote,
            config_file: resolved_cfg.map(|p| p.to_string_lossy().into_owned()),
        }
    }

    pub fn known_slots(&self) -> Vec<String> {
        let mut out = Vec::new();
        for p in &self.android_prod { out.push(p.slot.clone()); }
        for i in &self.android_pool_slots { out.push(format!("android-a{i}")); }
        for s in &self.ios_host.slots { out.push(s.clone()); }
        for s in &self.macos_host.slots { out.push(s.clone()); }
        for id in &self.win11_vm_ids { out.push(format!("win11-{id}")); }
        for v in &self.linux_vms { out.push(v.slot.clone()); }
        for r in &self.arm64_remote { out.push(r.slot.clone()); }
        out
    }

    pub fn files_dir(&self) -> PathBuf {
        env::var("MOBILE_SANDBOX_FILES_DIR")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(&self.vm_tools_dir).join("files"))
    }

    pub fn artifacts_dir(&self) -> PathBuf {
        env::var("MOBILE_SANDBOX_ARTIFACTS_DIR")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(&self.vm_tools_dir).join("artifacts"))
    }
}

fn merge_x86sim_host(dst: &mut X86SimHostConfig, v: &Value) {
    if let Some(p) = v.get("sshPort").and_then(|x| x.as_u64()) { dst.ssh_port = p as u16; }
    if let Some(s) = v.get("hubUrl").and_then(|x| x.as_str()) { dst.hub_url = s.to_string(); }
    if let Some(s) = v.get("hubToken").and_then(|x| x.as_str()) { dst.hub_token = s.to_string(); }
    if let Some(s) = v.get("hubTokenPath").and_then(|x| x.as_str()) { dst.hub_token_path = s.to_string(); }
    if let Some(s) = v.get("pool").and_then(|x| x.as_str()) { dst.pool = s.to_string(); }
    if let Some(arr) = v.get("slots").and_then(|x| x.as_array()) {
        dst.slots = arr.iter().filter_map(|x| x.as_str().map(String::from)).collect();
    }
    if let Some(obj) = v.get("env").and_then(|x| x.as_object()) {
        dst.env = obj.iter().filter_map(|(k, val)| val.as_str().map(|s| (k.clone(), s.to_string()))).collect();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Lease {
    pub slot: String,
    pub by: String,
    pub purpose: String,
    pub since: String,
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlotStatus {
    pub slot: String,
    pub host: String,
    pub platform: String,
    pub os: String,
    pub unit: String,
    pub state: String,
    pub cpu_pct: f64,
    pub ram_mib: u64,
    pub active_conns: u32,
    pub lease: Option<Lease>,
    pub usage: String,
    pub endpoint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetStatusReport {
    pub ok: bool,
    pub timestamp: String,
    pub leases_file: String,
    pub platforms: Vec<String>,
    pub summary: HashMap<String, usize>,
    pub total: usize,
    pub slots: Vec<SlotStatus>,
    pub cached: bool,
    pub transports: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Viewport {
    pub width: u32,
    pub height: u32,
    pub unit: String,
    pub scale: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiElement {
    #[serde(rename = "ref")]
    pub ref_id: String,
    pub role: String,
    pub name: String,
    pub cx: i32,
    pub cy: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bounds: Option<[i32; 4]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub states: Vec<String>,
    pub platform: String,
}

#[derive(Debug, Clone)]
pub struct FrameResult {
    pub buffer: Vec<u8>,
    pub content_type: String,
    pub format: String,
    pub width: u32,
    pub height: u32,
    pub viewport: Option<Viewport>,
    pub frame_hash: String,
    pub cached: bool,
    pub som: bool,
    pub transport: String,
}

#[derive(Debug, Clone)]
pub struct ApiError {
    pub status: u16,
    pub code: String,
    pub message: String,
    pub extra: Option<Value>,
}

impl ApiError {
    pub fn new(status: u16, code: impl Into<String>, message: impl Into<String>) -> Self {
        Self { status, code: code.into(), message: message.into(), extra: None }
    }
    pub fn with_extra(mut self, extra: Value) -> Self {
        self.extra = Some(extra);
        self
    }
    pub fn bad_request(code: impl Into<String>, msg: impl Into<String>) -> Self { Self::new(400, code, msg) }
    pub fn forbidden(code: impl Into<String>, msg: impl Into<String>) -> Self { Self::new(403, code, msg) }
    pub fn not_found(code: impl Into<String>, msg: impl Into<String>) -> Self { Self::new(404, code, msg) }
    pub fn conflict(code: impl Into<String>, msg: impl Into<String>) -> Self { Self::new(409, code, msg) }
    pub fn not_implemented(code: impl Into<String>, msg: impl Into<String>) -> Self { Self::new(501, code, msg) }
    pub fn unavailable(code: impl Into<String>, msg: impl Into<String>) -> Self { Self::new(503, code, msg) }
    pub fn internal(msg: impl Into<String>) -> Self { Self::new(500, "internal_error", msg) }

    pub fn to_json(&self) -> Value {
        let mut map = serde_json::Map::new();
        map.insert("ok".into(), Value::Bool(false));
        map.insert("error".into(), Value::String(self.code.clone()));
        map.insert("message".into(), Value::String(self.message.clone()));
        if let Some(Value::Object(ex)) = &self.extra {
            for (k, v) in ex {
                map.insert(k.clone(), v.clone());
            }
        }
        Value::Object(map)
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{} {}] {}", self.status, self.code, self.message)
    }
}

impl std::error::Error for ApiError {}

/// Symlink-safe host path jail matching `resolveJailedHostPath` in `src/driver_android.mjs`.
pub fn resolve_jailed_host_path(base_dir: &Path, raw_path: &str, must_exist: bool) -> Result<PathBuf, ApiError> {
    let raw = raw_path.trim();
    if raw.is_empty() {
        return Err(ApiError::bad_request("missing_local_path", "local_path is required"));
    }
    fs::create_dir_all(base_dir).map_err(|e| ApiError::internal(format!("mkdir jail base failed: {e}")))?;
    let canon_base = fs::canonicalize(base_dir)
        .map_err(|e| ApiError::internal(format!("canonicalize jail base failed: {e}")))?;

    let candidate = if Path::new(raw).is_absolute() {
        PathBuf::from(raw)
    } else {
        canon_base.join(raw)
    };

    // Normalize lexically first to reject obvious traversal before filesystem resolution
    let mut norm = PathBuf::new();
    for comp in candidate.components() {
        match comp {
            Component::ParentDir => { norm.pop(); }
            Component::CurDir => {}
            other => norm.push(other.as_os_str()),
        }
    }

    if must_exist {
        let resolved = fs::canonicalize(&norm)
            .map_err(|_| ApiError::forbidden("path_outside_jail", format!("path not accessible in jail: {raw}")))?;
        if !resolved.starts_with(&canon_base) {
            return Err(ApiError::forbidden("path_outside_jail", format!("path escapes jail: {raw}")));
        }
        return Ok(resolved);
    }

    // For output paths that may not exist yet, canonicalize the deepest existing ancestor
    let mut probe = norm.clone();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    while !probe.exists() {
        let Some(name) = probe.file_name() else {
            return Err(ApiError::forbidden("path_outside_jail", format!("invalid path: {raw}")));
        };
        tail.push(name.to_os_string());
        if !probe.pop() {
            return Err(ApiError::forbidden("path_outside_jail", format!("invalid path: {raw}")));
        }
    }
    let mut resolved = fs::canonicalize(&probe)
        .map_err(|_| ApiError::forbidden("path_outside_jail", format!("ancestor not resolvable: {raw}")))?;
    for part in tail.into_iter().rev() {
        resolved.push(part);
    }
    if !resolved.starts_with(&canon_base) {
        return Err(ApiError::forbidden("path_outside_jail", format!("path escapes jail: {raw}")));
    }
    Ok(resolved)
}

pub fn bool_flag(v: Option<&Value>) -> bool {
    match v {
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_i64() != Some(0),
        Some(Value::String(s)) => matches!(s.trim(), "1" | "true" | "yes" | "on"),
        _ => false,
    }
}

pub fn b64_decode(raw: &str) -> Option<Vec<u8>> {
    let clean: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.is_empty() {
        return Some(Vec::new());
    }
    base64::engine::general_purpose::STANDARD
        .decode(&clean)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(&clean))
        .ok()
}

pub fn mcp_text(res: &Value) -> String {
    res.get("content")
        .and_then(Value::as_array)
        .and_then(|arr| arr.iter().find(|c| c.get("type").and_then(Value::as_str) == Some("text")))
        .and_then(|c| c.get("text"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

pub fn is_valid_checkpoint_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 48
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub fn percent_decode(s: &str, plus_as_space: bool) -> String {
    fn hex_val(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(if plus_as_space && bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn truncate_chars(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

pub fn platform_capabilities_json() -> Value {
    json!({
        "android": {
            "coord_spaces": ["pixel", "norm1000"],
            "viewport_unit": "px",
            "som": true,
            "observe_envelope": true,
            "cairn_verify": true,
            "rl_vecenv": true,
            "checkpoint": "grpc-snapshot",
            "actions": ["capabilities","screenshot","snapshot","foreground","tap","click","double_click","right_click","drag","swipe","scroll","type","key","hotkey","button","launch","clipboard","location","file_push","file_pull","logs","processes","apps","network","checkpoint","baseline","verify","record","exec","batch"]
        },
        "ios": {
            "coord_spaces": ["point", "norm1000"],
            "viewport_unit": "pt",
            "som": true,
            "observe_envelope": true,
            "cairn_verify": true,
            "rl_vecenv": true,
            "checkpoint": "sim-saved",
            "actions": ["capabilities","screenshot","snapshot","foreground","tap","click","double_click","right_click","drag","swipe","scroll","type","key","hotkey","button","launch","clipboard","location","logs","processes","apps","network","checkpoint","baseline","verify","record","batch"]
        },
        "macos": {
            "coord_spaces": ["point", "norm1000"],
            "viewport_unit": "pt",
            "som": true,
            "observe_envelope": true,
            "cairn_verify": true,
            "rl_vecenv": true,
            "checkpoint": "sim-saved",
            "actions": ["capabilities","screenshot","snapshot","foreground","tap","click","double_click","right_click","drag","swipe","scroll","type","key","hotkey","button","launch","clipboard","location","file_push","file_pull","logs","processes","apps","network","checkpoint","baseline","verify","record","exec","batch"]
        },
        "windows": {
            "coord_spaces": ["pixel", "norm1000"],
            "viewport_unit": "px",
            "som": true,
            "observe_envelope": true,
            "cairn_verify": true,
            "rl_vecenv": true,
            "checkpoint": "qmp-frozen-cow",
            "actions": ["capabilities","screenshot","snapshot","foreground","tap","click","double_click","right_click","drag","swipe","scroll","type","key","hotkey","button","launch","clipboard","file_push","file_pull","logs","processes","apps","network","checkpoint","baseline","verify","record","exec","batch"]
        },
        "linux": {
            "coord_spaces": ["pixel", "norm1000"],
            "viewport_unit": "px",
            "som": true,
            "observe_envelope": true,
            "cairn_verify": true,
            "rl_vecenv": true,
            "checkpoint": "qmp-frozen-cow",
            "actions": ["capabilities","screenshot","snapshot","foreground","tap","click","double_click","right_click","drag","swipe","scroll","type","key","hotkey","button","launch","clipboard","file_push","file_pull","logs","processes","apps","network","checkpoint","baseline","verify","record","exec","batch"]
        }
    })
}
