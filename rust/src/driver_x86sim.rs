#![allow(dead_code)]

use crate::http_client::HttpPool;
use crate::pixel::{compute_frame_hash, probe_image_dims};
use crate::types::{UiElement, Viewport, X86SimHostConfig};
use base64::Engine;
use regex::Regex;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex as StdMutex, OnceLock};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;

const OCR_CACHE_MAX_ENTRIES: usize = 32;
const MACOS_LOGICAL_WIDTH: f64 = 1280.0;

pub fn macos_ocr_coord_scale(img_bytes: &[u8], logical_width: f64) -> f64 {
    match probe_image_dims(img_bytes) {
        Some((w, _)) if w > 0 && logical_width.is_finite() && logical_width > 0.0 => {
            logical_width / (w as f64)
        }
        _ => 1.0,
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct IosAxSnapshot {
    pub viewport: Option<Viewport>,
    pub orientation: String,
    pub front_bundle_id: String,
    pub elements: Vec<UiElement>,
}

pub fn parse_ios_ax_snapshot(text: &str) -> IosAxSnapshot {
    struct Res {
        dim: Regex,
        ori: Regex,
        front: Regex,
        el: Regex,
        coord: Regex,
        label: Regex,
        title: Regex,
        value: Regex,
        bare: Regex,
        id: Regex,
    }
    fn res() -> &'static Res {
        static R: OnceLock<Res> = OnceLock::new();
        R.get_or_init(|| Res {
            dim: Regex::new(r"(?i)\b(\d+)x(\d+)\s*pt\b").unwrap(),
            ori: Regex::new(r"(?i)\b(portrait|landscape)\b").unwrap(),
            front: Regex::new(r"(?i)\bfront[=\s]+([A-Za-z0-9._-]+)").unwrap(),
            el: Regex::new(r"^(@e\d+)\s+(\S+)\s*(.*)$").unwrap(),
            coord: Regex::new(r"\((-?\d+(?:\.\d+)?)\s*,\s*(-?\d+(?:\.\d+)?)\)(?:\s*\[[^\]]*\])*\s*$").unwrap(),
            label: Regex::new(r#"\blabel="([^"]*)""#).unwrap(),
            title: Regex::new(r#"\btitle="([^"]*)""#).unwrap(),
            value: Regex::new(r#"\bvalue="([^"]*)""#).unwrap(),
            bare: Regex::new(r#"^"((?:[^"\\]|\\.)*)""#).unwrap(),
            id: Regex::new(r#"\bid=(?:"([^"]*)"|([^\s\[]+))"#).unwrap(),
        })
    }
    let r = res();
    let mut viewport = None;
    let mut orientation = String::new();
    let mut front_bundle_id = String::new();
    let mut elements = Vec::new();

    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if viewport.is_none() && line.starts_with("device ") {
            if let Some(c) = r.dim.captures(line) {
                viewport = Some(Viewport {
                    width: c[1].parse().unwrap_or(0),
                    height: c[2].parse().unwrap_or(0),
                    unit: "pt".into(),
                    scale: 1.0,
                });
            }
            if let Some(c) = r.ori.captures(line) {
                orientation = c[1].to_ascii_lowercase();
            }
            if let Some(c) = r.front.captures(line) {
                front_bundle_id = c[1].to_string();
            }
            continue;
        }
        let Some(c) = r.el.captures(line) else { continue };
        let rest = &c[3];
        let Some(cm) = r.coord.captures(rest) else { continue };
        let cx = cm[1].parse::<f64>().unwrap_or(0.0).round() as i32;
        let cy = cm[2].parse::<f64>().unwrap_or(0.0).round() as i32;
        let pick = |re: &Regex| re.captures(rest).map(|m| m[1].to_string()).unwrap_or_default();
        let label = pick(&r.label);
        let title = pick(&r.title);
        let value = pick(&r.value);
        let bare_label = r
            .bare
            .captures(rest)
            .map(|m| m[1].replace("\\\"", "\"").replace("\\\\", "\\"))
            .unwrap_or_default();
        let id = r
            .id
            .captures(rest)
            .map(|m| m.get(1).or_else(|| m.get(2)).map(|g| g.as_str()).unwrap_or("").to_string())
            .unwrap_or_default();
        let name = if !label.is_empty() {
            label
        } else if !bare_label.is_empty() {
            bare_label
        } else if !title.is_empty() {
            title
        } else if !value.is_empty() {
            value.clone()
        } else {
            id.clone()
        };
        let mut states = Vec::new();
        if rest.contains("[covered]") {
            states.push("covered".to_string());
        }
        elements.push(UiElement {
            ref_id: c[1].to_string(),
            role: c[2].to_string(),
            name,
            cx,
            cy,
            bounds: Some([cx - 18, cy - 12, cx + 18, cy + 12]),
            value: if value.is_empty() { None } else { Some(value) },
            id: if id.is_empty() { None } else { Some(id) },
            states,
            platform: "ios".into(),
        });
    }

    IosAxSnapshot { viewport, orientation, front_bundle_id, elements }
}

pub fn parse_tesseract_tsv(tsv: &str, coord_scale: f64) -> Vec<UiElement> {
    let cs = if coord_scale.is_finite() && coord_scale > 0.0 { coord_scale } else { 1.0 };
    let mut elements = Vec::new();
    for (i, line) in tsv.lines().enumerate() {
        let line = line.trim_end_matches('\r');
        if i == 0 && line.starts_with("level\t") {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 12 || cols[0] == "level" {
            continue;
        }
        let text = cols[11].trim();
        let Ok(conf) = cols[10].trim().parse::<f64>() else { continue };
        if text.is_empty() || !conf.is_finite() || conf < 30.0 {
            continue;
        }
        let (Ok(rx), Ok(ry), Ok(rw), Ok(rh)) = (
            cols[6].trim().parse::<f64>(),
            cols[7].trim().parse::<f64>(),
            cols[8].trim().parse::<f64>(),
            cols[9].trim().parse::<f64>(),
        ) else { continue };
        if !rx.is_finite() || !ry.is_finite() || !rw.is_finite() || !rh.is_finite() || rw <= 0.0 || rh <= 0.0 {
            continue;
        }
        let x = (rx * cs).round() as i32;
        let y = (ry * cs).round() as i32;
        let w = (rw * cs).round() as i32;
        let h = (rh * cs).round() as i32;
        elements.push(UiElement {
            ref_id: format!("@o{}", elements.len() + 1),
            role: "ocr".into(),
            name: text.chars().take(96).collect(),
            cx: (x as f64 + w as f64 / 2.0).round() as i32,
            cy: (y as f64 + h as f64 / 2.0).round() as i32,
            bounds: Some([x, y, x + w, y + h]),
            value: None,
            id: None,
            states: Vec::new(),
            platform: "macos".into(),
        });
    }
    elements
}

fn find_tessdata(root: &Path) -> Option<PathBuf> {
    let base = root.join("usr/share/tesseract-ocr");
    if let Ok(rd) = std::fs::read_dir(&base) {
        for e in rd.flatten() {
            let cand = e.path().join("tessdata");
            if cand.is_dir() {
                return Some(cand);
            }
        }
    }
    for p in [root.join("usr/share/tessdata"), base.join("4.00/tessdata")] {
        if p.is_dir() {
            return Some(p);
        }
    }
    None
}

pub async fn run_local_ocr(png_bytes: &[u8], vm_tools_dir: &Path, coord_scale: f64) -> Result<Vec<UiElement>, String> {
    let bundled = vm_tools_dir.join("bin/tesseract");
    let bin: std::ffi::OsString = if bundled.exists() {
        bundled.into_os_string()
    } else {
        "tesseract".into()
    };
    let mut cmd = tokio::process::Command::new(bin);
    cmd.args(["stdin", "stdout", "--psm", "11", "tsv"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .env("OMP_THREAD_LIMIT", "2");

    let root = vm_tools_dir.join("root");
    if root.is_dir() {
        let mut ld = format!("{}:{}", root.join("usr/lib/x86_64-linux-gnu").display(), root.join("lib/x86_64-linux-gnu").display());
        if let Ok(prev) = std::env::var("LD_LIBRARY_PATH") {
            if !prev.is_empty() {
                ld.push(':');
                ld.push_str(&prev);
            }
        }
        cmd.env("LD_LIBRARY_PATH", ld);
        if let Some(tessdata) = find_tessdata(&root) {
            cmd.env("TESSDATA_PREFIX", tessdata);
        }
    }

    let mut child = cmd.spawn().map_err(|e| format!("spawn tesseract failed: {e}"))?;
    let mut stdin = child.stdin.take().ok_or_else(|| "tesseract stdin unavailable".to_string())?;
    let input = png_bytes.to_vec();
    let writer = tokio::spawn(async move {
        let r = stdin.write_all(&input).await;
        let _ = stdin.shutdown().await;
        r
    });
    let out = match crate::driver_android::wait_child_output_timeout(
        child,
        Duration::from_millis(12_000),
        "tesseract timed out after 12000ms",
    )
    .await
    {
        Ok(o) => {
            let _ = writer.await;
            o
        }
        Err(e) => {
            writer.abort();
            return Err(if e.starts_with("tesseract") { e } else { format!("tesseract {e}") });
        }
    };
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(format!("tesseract exited {}: {}", out.status, &err[..err.len().min(300)]));
    }
    let tsv = String::from_utf8_lossy(&out.stdout);
    Ok(parse_tesseract_tsv(&tsv, coord_scale))
}

pub fn parse_control_token(text: &str) -> String {
    for pat in [
        r#"control_token\s*[:=]\s*["']?([A-Za-z0-9._~+/=-]+)"#,
        r"Bearer\s+([A-Za-z0-9._~+/=-]{16,})",
        r"[#?&]t=([A-Za-z0-9._~+/=-]{16,})",
        r"\b([A-Za-z0-9_-]{24,})\b",
    ] {
        if let Ok(re) = Regex::new(pat) {
            if let Some(c) = re.captures(text) {
                return c[1].trim_end_matches(['"', '\'']).to_string();
            }
        }
    }
    for line in text.lines() {
        let s = line.trim().trim_matches(['"', '\'']);
        if !s.is_empty() && !s.starts_with('#') && !s.contains(char::is_whitespace) {
            return s.to_string();
        }
    }
    String::new()
}

pub fn read_hub_control_token(path: impl AsRef<Path>) -> String {
    std::fs::read_to_string(path.as_ref()).map(|s| parse_control_token(&s)).unwrap_or_default()
}

fn parse_sse_or_json(raw: &str) -> Result<Value, String> {
    for line in raw.lines() {
        let l = line.trim();
        if let Some(data) = l.strip_prefix("data:") {
            let data = data.trim();
            if data == "[DONE]" {
                continue;
            }
            if let Ok(v) = serde_json::from_str::<Value>(data) {
                if v.get("result").is_some() || v.get("error").is_some() || v.get("id").is_some() {
                    return Ok(v);
                }
            }
        }
    }
    serde_json::from_str(raw.trim()).map_err(|e| format!("parse MCP response failed: {e}"))
}

fn mcp_text(result: &Value) -> String {
    result
        .get("content")
        .and_then(|c| c.as_array())
        .and_then(|arr| arr.iter().find(|c| c.get("type").and_then(|t| t.as_str()) == Some("text")))
        .and_then(|c| c.get("text"))
        .and_then(|t| t.as_str())
        .unwrap_or("")
        .to_string()
}

fn parse_json_or_raw(s: &str) -> Value {
    serde_json::from_str(s).unwrap_or_else(|_| Value::String(s.to_string()))
}

pub struct X86SimDriver {
    pub cfg: X86SimHostConfig,
    pub http: HttpPool,
    pub vm_tools_dir: PathBuf,
    hub_url: String,
    token: String,
    session_id: Mutex<String>,
    initialized: Mutex<bool>,
    req_id: AtomicU64,
    ocr_cache: StdMutex<VecDeque<(String, Vec<UiElement>)>>,
}

impl X86SimDriver {
    pub fn new(cfg: X86SimHostConfig, http: HttpPool, vm_tools_dir: impl Into<PathBuf>) -> Self {
        let hub_url = cfg.hub_url.trim().trim_end_matches('/').to_string();
        let token = {
            let t = cfg.hub_token.trim();
            if !t.is_empty() {
                t.to_string()
            } else if !cfg.hub_token_path.trim().is_empty() {
                read_hub_control_token(cfg.hub_token_path.trim())
            } else {
                String::new()
            }
        };
        Self {
            cfg,
            http,
            vm_tools_dir: vm_tools_dir.into(),
            hub_url,
            token,
            session_id: Mutex::new(String::new()),
            initialized: Mutex::new(false),
            req_id: AtomicU64::new(1),
            ocr_cache: StdMutex::new(VecDeque::with_capacity(OCR_CACHE_MAX_ENTRIES)),
        }
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    pub fn has_hub(&self) -> bool {
        !self.hub_url.is_empty()
    }

    async fn ensure_session(&self, guard_init: &mut tokio::sync::MutexGuard<'_, bool>) -> Result<String, String> {
        let mut sid = self.session_id.lock().await;
        if **guard_init && !sid.is_empty() {
            return Ok(sid.clone());
        }
        if !self.has_hub() {
            return Err("x86sim hub_url not configured".into());
        }
        let id = self.req_id.fetch_add(1, Ordering::Relaxed);
        let body = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "mobile-sandbox", "version": env!("CARGO_PKG_VERSION") }
            }
        });
        let raw = serde_json::to_vec(&body).map_err(|e| e.to_string())?;
        let url = format!("{}/mcp", self.hub_url);
        let mut hdrs: Vec<(&str, &str)> = vec![("Content-Type", "application/json"), ("Accept", "application/json, text/event-stream")];
        let auth = if self.token.is_empty() { String::new() } else { format!("Bearer {}", self.token) };
        if !auth.is_empty() {
            hdrs.push(("Authorization", auth.as_str()));
        }
        let resp = self.http.request("POST", &url, &hdrs, Some(&raw), 8_000).await?;
        if !(200..300).contains(&resp.status) {
            return Err(format!("x86Sim Hub MCP init HTTP {}", resp.status));
        }
        let new_sid = resp.header("mcp-session-id").unwrap_or("").to_string();
        *sid = new_sid.clone();
        **guard_init = true;
        Ok(new_sid)
    }

    pub async fn mcp_rpc(&self, method: &str, params: Value, timeout_ms: u64) -> Result<Value, String> {
        if !self.has_hub() {
            return Err("x86sim hub_url not configured".into());
        }
        let mut init_guard = self.initialized.lock().await;
        for attempt in 0..2 {
            let sid = self.ensure_session(&mut init_guard).await?;
            let id = self.req_id.fetch_add(1, Ordering::Relaxed);
            let body = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params });
            let raw = serde_json::to_vec(&body).map_err(|e| e.to_string())?;
            let url = format!("{}/mcp", self.hub_url);
            let auth = if self.token.is_empty() { String::new() } else { format!("Bearer {}", self.token) };
            let mut hdrs: Vec<(&str, &str)> = vec![
                ("Content-Type", "application/json"),
                ("Accept", "application/json, text/event-stream"),
            ];
            if !auth.is_empty() {
                hdrs.push(("Authorization", auth.as_str()));
            }
            if !sid.is_empty() {
                hdrs.push(("Mcp-Session-Id", sid.as_str()));
            }
            let resp = self.http.request("POST", &url, &hdrs, Some(&raw), timeout_ms).await?;
            if (resp.status == 400 || resp.status == 404) && attempt == 0 {
                *self.session_id.lock().await = String::new();
                *init_guard = false;
                continue;
            }
            if !(200..300).contains(&resp.status) {
                return Err(format!("x86Sim Hub MCP {method} HTTP {}", resp.status));
            }
            let parsed = parse_sse_or_json(&resp.text())?;
            if let Some(err) = parsed.get("error") {
                let msg = err.get("message").and_then(|m| m.as_str()).unwrap_or("unknown MCP error");
                return Err(format!("x86Sim MCP {method} error: {msg}"));
            }
            return Ok(parsed.get("result").cloned().unwrap_or(json!({})));
        }
        Err(format!("x86Sim Hub MCP {method} failed after session re-init"))
    }

    pub async fn call_tool(&self, tool: &str, args: Value) -> Result<Value, String> {
        self.mcp_rpc("tools/call", json!({ "name": tool, "arguments": args }), 20_000).await
    }

    async fn call_tool_checked(&self, tool: &str, args: Value) -> Result<Value, String> {
        let r = self.call_tool(tool, args).await?;
        if r.get("isError").and_then(|b| b.as_bool()).unwrap_or(false) {
            return Err(mcp_text(&r));
        }
        Ok(r)
    }

    pub async fn probe_hub(&self) -> Value {
        if !self.has_hub() {
            return json!({ "configured": false, "reachable": false, "status": 0, "fast_path": false });
        }
        let auth = if self.token.is_empty() { String::new() } else { format!("Bearer {}", self.token) };
        let hdrs: Vec<(&str, &str)> = if auth.is_empty() { vec![] } else { vec![("Authorization", auth.as_str())] };
        match self.http.request("GET", &self.hub_url, &hdrs, None, 3_000).await {
            Ok(r) => json!({
                "configured": true,
                "url": self.hub_url,
                "reachable": (200..400).contains(&r.status) || r.status == 401,
                "status": r.status,
                "fast_path": true,
            }),
            Err(e) => json!({
                "configured": true,
                "url": self.hub_url,
                "reachable": false,
                "status": 0,
                "fast_path": true,
                "error": e,
            }),
        }
    }

    fn annotate_list_transport(v: Value, transport: &str) -> Value {
        match v {
            Value::Object(mut obj) => {
                obj.insert("transport".to_string(), json!(transport));
                Value::Object(obj)
            }
            Value::Array(arr) => json!({ "phones": arr, "transport": transport }),
            other => json!({ "raw": other, "transport": transport }),
        }
    }

    pub async fn list_devices(&self) -> Result<Value, String> {
        let auth = if self.token.is_empty() { String::new() } else { format!("Bearer {}", self.token) };
        for ep in ["/api/phones", "/api/devices"] {
            let url = format!("{}{}", self.hub_url, ep);
            let hdrs: Vec<(&str, &str)> = if auth.is_empty() { vec![] } else { vec![("Authorization", auth.as_str())] };
            if let Ok(resp) = self.http.request("GET", &url, &hdrs, None, 8_000).await {
                if (200..300).contains(&resp.status) {
                    if let Ok(v) = resp.json() {
                        return Ok(Self::annotate_list_transport(v, "hub-http"));
                    }
                }
            }
        }
        if let Ok(r) = self.call_tool_checked("device_list", json!({})).await {
            let txt = mcp_text(&r);
            if !txt.is_empty() {
                if let Ok(v) = serde_json::from_str::<Value>(txt.trim()) {
                    return Ok(Self::annotate_list_transport(v, "hub-mcp"));
                }
            }
            return Ok(Self::annotate_list_transport(r, "hub-mcp"));
        }
        Err("list_devices failed via REST /api/phones, /api/devices, and MCP device_list".into())
    }

    pub async fn pool_status(&self, pool: &str) -> Result<Value, String> {
        let r = self.call_tool_checked("pool_status", json!({ "pool": pool })).await?;
        let txt = mcp_text(&r);
        if txt.trim().is_empty() {
            Ok(r)
        } else {
            Ok(serde_json::from_str(txt.trim()).unwrap_or(r))
        }
    }

    pub async fn screenshot(&self, phone: &str, format: &str) -> Result<Vec<u8>, String> {
        self.screenshot_scaled(phone, format, None).await
    }

    pub async fn screenshot_scaled(&self, phone: &str, format: &str, scale: Option<u32>) -> Result<Vec<u8>, String> {
        let fmt = if format == "jpeg" || format == "jpg" { "jpeg" } else { "png" };
        let mut args = json!({ "phone": phone, "format": fmt, "settle": false });
        if let Some(sc) = scale.filter(|&s| s >= 1) {
            args["scale"] = json!(sc.min(8));
        }
        if let Ok(r) = self.call_tool_checked("screenshot", args).await {
            if let Some(img) = r.get("content").and_then(|c| c.as_array()).and_then(|arr| {
                arr.iter().find(|c| c.get("type").and_then(|t| t.as_str()) == Some("image"))
            }) {
                if let Some(data) = img.get("data").and_then(|d| d.as_str()) {
                    if let Ok(buf) = base64::engine::general_purpose::STANDARD.decode(data) {
                        if buf.len() >= 32 {
                            return Ok(buf);
                        }
                    }
                }
            }
        }
        let auth = if self.token.is_empty() { String::new() } else { format!("Bearer {}", self.token) };
        for path in [
            format!("/api/devices/{phone}/screenshot"),
            format!("/api/phones/{phone}/screenshot"),
        ] {
            let url = format!("{}{}", self.hub_url, path);
            let hdrs: Vec<(&str, &str)> = if auth.is_empty() { vec![] } else { vec![("Authorization", auth.as_str())] };
            if let Ok(resp) = self.http.request("GET", &url, &hdrs, None, 15_000).await {
                if (200..300).contains(&resp.status) && resp.body.len() >= 32 {
                    let is_json = resp.header("content-type").map(|c| c.contains("json")).unwrap_or(false);
                    if !is_json {
                        return Ok(resp.body);
                    }
                }
            }
        }
        Err(format!("screenshot failed for {phone}"))
    }

    pub async fn snapshot(&self, phone: &str, compact: bool, ocr: bool) -> Result<Value, String> {
        let mut args = json!({ "phone": phone, "compact": compact });
        if ocr {
            args["ocr"] = Value::Bool(true);
        }
        let mcp_err = match self.call_tool("snapshot", args).await {
            Ok(r) if !r.get("isError").and_then(|b| b.as_bool()).unwrap_or(false) => {
                let snap_text = mcp_text(&r).trim().to_string();
                let snap = parse_ios_ax_snapshot(&snap_text);
                let mut out = json!({
                    "ok": true,
                    "phone": phone,
                    "method": if ocr { "x86sim-ocr" } else { "ax-tree" },
                    "count": snap.elements.len(),
                    "elements": serde_json::to_value(&snap.elements).unwrap_or(Value::Array(vec![])),
                    "snapshot": snap_text,
                    "transport": "hub-mcp",
                });
                if let Some(vp) = &snap.viewport {
                    out["viewport"] = json!({ "width": vp.width, "height": vp.height, "unit": vp.unit, "scale": vp.scale });
                }
                if !snap.orientation.is_empty() {
                    out["orientation"] = Value::String(snap.orientation);
                }
                if !snap.front_bundle_id.is_empty() {
                    out["front_bundle_id"] = Value::String(snap.front_bundle_id);
                }
                return Ok(out);
            }
            Ok(r) => mcp_text(&r),
            Err(e) => e,
        };

        // Retail macOS fallback: scale=3 JPEG + dynamic coord_scale (logical 1280pt / actual width)
        // + frame-hash OCR cache so coordinates never drift and repeat snapshots avoid re-running Tesseract.
        if let Ok(img) = self.screenshot_scaled(phone, "jpeg", Some(3)).await {
            let coord_scale = macos_ocr_coord_scale(&img, MACOS_LOGICAL_WIDTH);
            let cache_key = format!("{}:{:.4}", compute_frame_hash(&img), coord_scale);
            let cached_els = {
                let cache = self.ocr_cache.lock().unwrap_or_else(|e| e.into_inner());
                cache.iter().find(|(k, _)| k == &cache_key).map(|(_, v)| v.clone())
            };
            let ocr_res = match cached_els {
                Some(els) => Ok(els),
                None => match run_local_ocr(&img, &self.vm_tools_dir, coord_scale).await {
                    Ok(els) => {
                        if !els.is_empty() {
                            let mut cache = self.ocr_cache.lock().unwrap_or_else(|e| e.into_inner());
                            if cache.len() >= OCR_CACHE_MAX_ENTRIES {
                                cache.pop_front();
                            }
                            cache.push_back((cache_key, els.clone()));
                        }
                        Ok(els)
                    }
                    Err(e) => Err(e),
                },
            };
            if let Ok(elements) = ocr_res {
                if !elements.is_empty() {
                    let snap_lines: Vec<String> = elements
                        .iter()
                        .map(|e| format!("{} [{}] \"{}\" ({},{})", e.ref_id, e.role, e.name, e.cx, e.cy))
                        .collect();
                    return Ok(json!({
                        "ok": true,
                        "phone": phone,
                        "method": "ocr",
                        "count": elements.len(),
                        "elements": serde_json::to_value(&elements).unwrap_or(Value::Array(vec![])),
                        "snapshot": snap_lines.join("\n"),
                        "transport": "hub-mcp+local-ocr",
                    }));
                }
            }
        }
        Err(if mcp_err.is_empty() { format!("snapshot failed for {phone}") } else { mcp_err })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
    use tokio::net::{TcpListener, TcpStream};

    #[test]
    fn test_parse_ios_ax_snapshot_full() {
        let text = r#"device ios-1 · 402x874 pt · portrait · front com.apple.Preferences
@e1 button "Settings" (60,100)
@e2 cell label="General" id=settings.general (201,325)
@e3 button title="About" value="1.0" id=com.apple.settings.general.about (201,325) [covered]
@e4 text "Escaped \"quote\"" (100.6, 200.4)
"#;
        let snap = parse_ios_ax_snapshot(text);
        let vp = snap.viewport.unwrap();
        assert_eq!((vp.width, vp.height, vp.unit.as_str()), (402, 874, "pt"));
        assert_eq!(snap.orientation, "portrait");
        assert_eq!(snap.front_bundle_id, "com.apple.Preferences");
        assert_eq!(snap.elements.len(), 4);
        assert_eq!(snap.elements[0].name, "Settings");
        assert_eq!(snap.elements[1].name, "General");
        assert_eq!(snap.elements[1].id.as_deref(), Some("settings.general"));
        assert_eq!(snap.elements[2].name, "About");
        assert_eq!(snap.elements[2].value.as_deref(), Some("1.0"));
        assert_eq!(snap.elements[2].bounds, Some([183, 313, 219, 337]));
        assert_eq!(snap.elements[2].states, vec!["covered".to_string()]);
        assert_eq!(snap.elements[3].name, "Escaped \"quote\"");
        assert_eq!((snap.elements[3].cx, snap.elements[3].cy), (101, 200));
        assert_eq!(snap.elements[0].platform, "ios");
        assert_eq!(snap.elements[0].ref_id, "@e1");
    }

    #[test]
    fn test_parse_tesseract_tsv_retina_scale() {
        let tsv = "level\tpage_num\tblock_num\tpar_num\tline_num\tword_num\tleft\ttop\twidth\theight\tconf\ttext\n\
                   5\t1\t1\t1\t1\t1\t100\t200\t120\t40\t96.5\tHello\n\
                   5\t1\t1\t1\t1\t2\t240\t200\t100\t40\t20.0\tLowConf\n\
                   5\t1\t1\t1\t1\t3\t0\t0\t0\t40\t90.0\tZeroW\n\
                   5\t1\t1\t1\t1\t4\t20\t30\t60\t30\t45.0\tWorld\n";
        let els = parse_tesseract_tsv(tsv, 0.5);
        assert_eq!(els.len(), 2);
        assert_eq!(els[0].ref_id, "@o1");
        assert_eq!(els[1].ref_id, "@o2");
        assert_eq!(els[0].role, "ocr");
        assert_eq!(els[0].platform, "macos");
        assert_eq!(els[0].bounds, Some([50, 100, 110, 120]));
        assert_eq!((els[0].cx, els[0].cy), (80, 110));
        assert_eq!(els[1].name, "World");
    }

    #[test]
    fn test_control_token_parsing() {
        assert_eq!(parse_control_token("control_token: abcdef0123456789abcdef\n"), "abcdef0123456789abcdef");
        assert_eq!(parse_control_token("control_token: short-tok_1\n"), "short-tok_1");
        assert_eq!(parse_control_token("rawtoken1234567890abcdef\n"), "rawtoken1234567890abcdef");
        let dir = std::env::temp_dir().join(format!("ms-tok-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("hub.txt");
        std::fs::write(&f, "control_token: file_token_abcdefghijkl\n").unwrap();
        assert_eq!(read_hub_control_token(&f), "file_token_abcdefghijkl");
        let _ = std::fs::remove_file(&f);
        let _ = std::fs::remove_dir(&dir);
    }

    async fn read_request(stream: &mut TcpStream) -> (String, String, String) {
        let mut reader = BufReader::new(&mut *stream);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        let mut parts = line.split_whitespace();
        let method = parts.next().unwrap_or("").to_string();
        let path = parts.next().unwrap_or("").to_string();
        let mut cl = 0usize;
        let mut session_hdr = String::new();
        let mut auth_hdr = String::new();
        loop {
            let mut h = String::new();
            if reader.read_line(&mut h).await.unwrap_or(0) == 0 || h == "\r\n" || h == "\n" {
                break;
            }
            let low = h.to_ascii_lowercase();
            if let Some(v) = low.strip_prefix("content-length:") {
                cl = v.trim().parse().unwrap_or(0);
            } else if let Some(v) = h.to_ascii_lowercase().strip_prefix("mcp-session-id:") {
                session_hdr = v.trim().to_string();
            } else if h.trim().to_ascii_lowercase().starts_with("authorization:") {
                auth_hdr = h.trim()["authorization:".len()..].trim().to_string();
            }
        }
        let mut buf = vec![0u8; cl];
        if cl > 0 {
            reader.read_exact(&mut buf).await.unwrap();
        }
        let body = String::from_utf8_lossy(&buf).to_string();
        // We only ever handle one request per connection in the test server.
        let _ = reader;
        (format!("{method} {path}|{session_hdr}|{auth_hdr}"), body, session_hdr)
    }

    async fn write_http(stream: &mut TcpStream, status: u16, headers: &[(&str, &str)], body: &[u8]) {
        let mut resp = format!("HTTP/1.1 {status} OK\r\nConnection: close\r\nContent-Length: {}\r\n", body.len());
        for (k, v) in headers {
            resp.push_str(&format!("{k}: {v}\r\n"));
        }
        resp.push_str("\r\n");
        stream.write_all(resp.as_bytes()).await.unwrap();
        stream.write_all(body).await.unwrap();
        stream.flush().await.unwrap();
    }

    #[tokio::test]
    async fn test_mock_streamable_mcp_session_json_sse_and_reinit() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let init_count = Arc::new(AtomicUsize::new(0));
        let saw_auth = Arc::new(AtomicBool::new(false));
        let expired = Arc::new(AtomicBool::new(false));
        let ic = init_count.clone();
        let sa = saw_auth.clone();
        let ex = expired.clone();

        let server = tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let ic = ic.clone();
                let sa = sa.clone();
                let ex = ex.clone();
                tokio::spawn(async move {
                    let (meta, body, sid) = read_request(&mut stream).await;
                    {
                        let parts: Vec<&str> = meta.split('|').collect();
                        if parts.len() >= 3 && parts[2] == "Bearer secret-tok-1234567890" {
                            sa.store(true, Ordering::SeqCst);
                        }
                    }
                    let v: Value = serde_json::from_str(&body).unwrap_or(json!({}));
                    let method = v.get("method").and_then(|m| m.as_str()).unwrap_or("");
                    if method == "initialize" {
                        ic.fetch_add(1, Ordering::SeqCst);
                        let b = br#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05"}}"#;
                        write_http(&mut stream, 200, &[("Content-Type", "application/json"), ("Mcp-Session-Id", "sess-abc-1")], b).await;
                    } else if method == "tools/call" {
                        let tool = v["params"]["name"].as_str().unwrap_or("");
                        if tool == "expire_tool" && !ex.swap(true, Ordering::SeqCst) {
                            write_http(&mut stream, 404, &[], b"session expired").await;
                            return;
                        }
                        if sid != "sess-abc-1" {
                            write_http(&mut stream, 400, &[], b"bad session").await;
                            return;
                        }
                        let id = v.get("id").cloned().unwrap_or(json!(1));
                        if tool == "sse_tool" {
                            let payload = json!({"jsonrpc":"2.0","id":id,"result":{"content":[{"type":"text","text":"sse-ok"}]}});
                            let s = format!("event: message\ndata: {}\n\n", payload);
                            write_http(&mut stream, 200, &[("Content-Type", "text/event-stream")], s.as_bytes()).await;
                        } else if tool == "screenshot" {
                            let png = vec![0x89u8, b'P', b'N', b'G'];
                            let mut full = png.clone();
                            full.resize(64, 0xAB);
                            let data = base64::engine::general_purpose::STANDARD.encode(&full);
                            let payload = json!({"jsonrpc":"2.0","id":id,"result":{"content":[{"type":"image","data":data}]}});
                            write_http(&mut stream, 200, &[("Content-Type", "application/json")], payload.to_string().as_bytes()).await;
                        } else {
                            let payload = json!({"jsonrpc":"2.0","id":id,"result":{"content":[{"type":"text","text":"json-ok"}],"isError":false}});
                            write_http(&mut stream, 200, &[("Content-Type", "application/json")], payload.to_string().as_bytes()).await;
                        }
                    } else if meta.starts_with("GET ") {
                        write_http(&mut stream, 200, &[("Content-Type", "application/json")], b"{\"ok\":true}").await;
                    } else {
                        write_http(&mut stream, 404, &[], b"not found").await;
                    }
                });
            }
        });

        let tmp = std::env::temp_dir().join(format!("ms-x86sim-tok-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(tmp.join("hub.key"), "control_token: secret-tok-1234567890\n").unwrap();

        let cfg = X86SimHostConfig {
            ssh_port: 0,
            hub_url: format!("http://{addr}"),
            hub_token: String::new(),
            hub_token_path: tmp.join("hub.key").to_string_lossy().into_owned(),
            pool: "ios".into(),
            env: HashMap::new(),
            slots: vec![],
        };
        let driver = X86SimDriver::new(cfg, HttpPool::new(), &tmp);
        assert_eq!(driver.token(), "secret-tok-1234567890");

        let r1 = driver.call_tool("tap", json!({"phone":"ios-1","target":"@e1"})).await.unwrap();
        assert_eq!(mcp_text(&r1), "json-ok");

        let r2 = driver.call_tool("sse_tool", json!({})).await.unwrap();
        assert_eq!(mcp_text(&r2), "sse-ok");

        let r3 = driver.call_tool("expire_tool", json!({})).await.unwrap();
        assert_eq!(mcp_text(&r3), "json-ok");
        assert!(init_count.load(Ordering::SeqCst) >= 2);

        let shot = driver.screenshot("ios-1", "png").await.unwrap();
        assert_eq!(shot.len(), 64);
        assert_eq!(&shot[..4], &[0x89, b'P', b'N', b'G']);

        let probe = driver.probe_hub().await;
        assert_eq!(probe["reachable"], Value::Bool(true));
        assert!(saw_auth.load(Ordering::SeqCst));

        let listed = driver.list_devices().await.unwrap();
        assert_eq!(listed["transport"], json!("hub-http"));

        server.abort();
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn test_list_devices_mcp_fallback_sets_transport() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let (meta, body, _) = read_request(&mut stream).await;
                    if meta.starts_with("GET ") {
                        write_http(&mut stream, 404, &[], b"not found").await;
                        return;
                    }
                    let v: Value = serde_json::from_str(&body).unwrap_or(json!({}));
                    let method = v.get("method").and_then(|m| m.as_str()).unwrap_or("");
                    if method == "initialize" {
                        let b = br#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05"}}"#;
                        write_http(&mut stream, 200, &[("Content-Type", "application/json"), ("Mcp-Session-Id", "sess-mcp-1")], b).await;
                    } else {
                        let id = v.get("id").cloned().unwrap_or(json!(1));
                        let payload = json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "content": [{"type": "text", "text": "[{\"name\":\"ios-1\",\"state\":\"running\"}]"}],
                                "isError": false
                            }
                        });
                        write_http(&mut stream, 200, &[("Content-Type", "application/json")], payload.to_string().as_bytes()).await;
                    }
                });
            }
        });
        let cfg = X86SimHostConfig {
            ssh_port: 0,
            hub_url: format!("http://{addr}"),
            hub_token: String::new(),
            hub_token_path: String::new(),
            pool: "ios".into(),
            env: HashMap::new(),
            slots: vec![],
        };
        let driver = X86SimDriver::new(cfg, HttpPool::new(), std::env::temp_dir());
        let listed = driver.list_devices().await.unwrap();
        assert_eq!(listed["transport"], json!("hub-mcp"));
        assert_eq!(listed["phones"][0]["name"], json!("ios-1"));
        server.abort();
    }

    #[test]
    fn test_macos_ocr_coord_scale_adapts_to_image_dimensions() {
        let mk_jpeg = |w: u16, h: u16| -> Vec<u8> {
            let mut jpg = vec![0xff, 0xd8, 0xff, 0xc0, 0x00, 0x11, 0x08];
            jpg.extend_from_slice(&h.to_be_bytes());
            jpg.extend_from_slice(&w.to_be_bytes());
            jpg.extend_from_slice(&[0x03; 12]);
            jpg
        };
        let s3 = macos_ocr_coord_scale(&mk_jpeg(853, 533), 1280.0);
        assert!((s3 - (1280.0 / 853.0)).abs() < 1e-6);
        assert!((macos_ocr_coord_scale(&mk_jpeg(1280, 800), 1280.0) - 1.0).abs() < 1e-6);
        assert!((macos_ocr_coord_scale(&mk_jpeg(2560, 1600), 1280.0) - 0.5).abs() < 1e-6);
        assert_eq!(macos_ocr_coord_scale(b"not-an-image", 1280.0), 1.0);

        let tsv = "level\tpage_num\tblock_num\tpar_num\tline_num\tword_num\tleft\ttop\twidth\theight\tconf\ttext\n\
                   5\t1\t1\t1\t1\t1\t800\t10\t40\t20\t95\tClock\n";
        let els_853 = parse_tesseract_tsv(tsv, s3);
        assert!(els_853[0].cx <= 1280, "scaled cx must stay within 1280pt viewport: {}", els_853[0].cx);
        let els_1280 = parse_tesseract_tsv(tsv, macos_ocr_coord_scale(&mk_jpeg(1280, 800), 1280.0));
        assert_eq!(els_1280[0].cx, 820);
    }
}
