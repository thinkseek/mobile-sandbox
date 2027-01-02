use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{json, Map, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use crate::driver_android::map_key_name;
use crate::fleet::{AndroidSlotSpec, VmFleetManager};
use crate::types::{ApiError, FleetConfig, VERSION};
use crate::verifier_rl::strip_and_encode_binary_rl;

const UI_CONSOLE_HTML: &str = include_str!("../../src/ui_console.html");
const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_HEADER_BYTES: usize = 64 * 1024;

const UI_CSP: &str = "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' blob: data:; connect-src 'self'; frame-ancestors 'none'";

#[derive(Default)]
struct LegacyFleetState {
    user_bindings: HashMap<String, String>,
    exclusive_leases: HashMap<String, (String, u64)>,
}

struct GatewayState {
    fleet: Arc<VmFleetManager>,
    legacy: Mutex<LegacyFleetState>,
}

struct Request {
    method: String,
    path: String,
    query: HashMap<String, String>,
    headers: HashMap<String, String>,
    body: Vec<u8>,
    keep_alive: bool,
}

struct Response {
    status: u16,
    content_type: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    close: bool,
}

impl Response {
    fn new(status: u16, content_type: &str, body: Vec<u8>) -> Self {
        Self { status, content_type: content_type.to_string(), headers: Vec::new(), body, close: false }
    }

    fn json(status: u16, val: &Value) -> Self {
        Self::new(status, "application/json", serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec()))
    }

    fn err(status: u16, code: &str) -> Self {
        Self::json(status, &json!({ "ok": false, "error": code }))
    }

    fn api_err(e: ApiError) -> Self {
        Self::json(e.status, &e.to_json())
    }

    fn binary_rl(status: u16, val: Value) -> Self {
        let mut r = Self::new(status, "application/octet-stream", strip_and_encode_binary_rl(val));
        r.headers.push(("Cache-Control".into(), "no-store".into()));
        r
    }

    fn header(mut self, k: &str, v: impl Into<String>) -> Self {
        self.headers.push((k.to_string(), v.into()));
        self
    }
}

pub async fn start_gateway_server(
    fleet: Arc<VmFleetManager>,
    host: &str,
    port: u16,
) -> Result<(SocketAddr, JoinHandle<()>), String> {
    let listener = TcpListener::bind((host, port)).await.map_err(|e| format!("bind {host}:{port} failed: {e}"))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    fleet.start_background_tasks();
    let state = Arc::new(GatewayState { fleet, legacy: Mutex::new(LegacyFleetState::default()) });
    let handle = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let _ = stream.set_nodelay(true);
                    let st = state.clone();
                    tokio::spawn(async move {
                        let _ = serve_connection(stream, st).await;
                    });
                }
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
        }
    });
    Ok((addr, handle))
}

pub async fn serve_gateway(host: &str, port: u16) -> Result<(), String> {
    let cfg = FleetConfig::load(None, None);
    let fleet = Arc::new(VmFleetManager::new(cfg));
    let (addr, handle) = start_gateway_server(fleet, host, port).await?;
    eprintln!("mobile-sandbox rust gateway listening on http://{addr}");
    #[cfg(unix)]
    {
        let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .map_err(|e| format!("sigterm handler failed: {e}"))?;
        tokio::select! {
            r = tokio::signal::ctrl_c() => { r.map_err(|e| e.to_string())?; }
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await.map_err(|e| e.to_string())?;
    }
    handle.abort();
    Ok(())
}

async fn read_line_capped<R: tokio::io::AsyncBufRead + Unpin>(reader: &mut R, max: usize) -> std::io::Result<Option<Vec<u8>>> {
    let mut buf = Vec::with_capacity(256);
    let n = reader.read_until(b'\n', &mut buf).await?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > max {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "header line too long"));
    }
    Ok(Some(buf))
}

async fn serve_connection(stream: TcpStream, state: Arc<GatewayState>) -> std::io::Result<()> {
    let (rd, mut wr) = stream.into_split();
    let mut reader = BufReader::new(rd);
    loop {
        let line = match read_line_capped(&mut reader, MAX_HEADER_BYTES).await {
            Ok(Some(l)) => l,
            Ok(None) => break,
            Err(_) => break,
        };
        let line_str = String::from_utf8_lossy(&line);
        let trimmed = line_str.trim_end_matches(['\r', '\n']);
        if trimmed.trim().is_empty() {
            continue;
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() != 3 || !parts[2].starts_with("HTTP/") {
            let mut r = Response::err(400, "bad_request");
            r.close = true;
            write_response(&mut wr, &r, false, false).await?;
            break;
        }
        let method = parts[0].to_ascii_uppercase();
        let is_http10 = parts[2] == "HTTP/1.0";

        let mut headers: HashMap<String, String> = HashMap::new();
        let mut header_bytes = 0usize;
        let mut bad_header = false;
        loop {
            match read_line_capped(&mut reader, MAX_HEADER_BYTES).await {
                Ok(Some(h)) => {
                    header_bytes += h.len();
                    let s = String::from_utf8_lossy(&h);
                    let s = s.trim_end_matches(['\r', '\n']);
                    if s.is_empty() {
                        break;
                    }
                    if header_bytes > MAX_HEADER_BYTES {
                        bad_header = true;
                        break;
                    }
                    if let Some((k, v)) = s.split_once(':') {
                        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                    } else {
                        bad_header = true;
                        break;
                    }
                }
                _ => {
                    bad_header = true;
                    break;
                }
            }
        }
        if bad_header {
            let mut r = Response::err(400, "bad_request");
            r.close = true;
            write_response(&mut wr, &r, false, false).await?;
            break;
        }

        let conn_hdr = headers.get("connection").map(|s| s.to_ascii_lowercase()).unwrap_or_default();
        let keep_alive = if is_http10 {
            conn_hdr.split(',').any(|t| t.trim() == "keep-alive")
        } else {
            !conn_hdr.split(',').any(|t| t.trim() == "close")
        };

        if headers.get("expect").map(|s| s.eq_ignore_ascii_case("100-continue")).unwrap_or(false) {
            wr.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
        }

        let mut body = Vec::new();
        let mut body_err: Option<Response> = None;
        let te_chunked = headers.get("transfer-encoding").map(|s| s.to_ascii_lowercase().contains("chunked")).unwrap_or(false);
        if te_chunked {
            loop {
                let sz_line = match read_line_capped(&mut reader, 1024).await {
                    Ok(Some(l)) => String::from_utf8_lossy(&l).to_string(),
                    _ => {
                        body_err = Some(Response::err(400, "bad_chunk"));
                        break;
                    }
                };
                let hex = sz_line.split(';').next().unwrap_or("").trim();
                match usize::from_str_radix(hex, 16) {
                    Ok(0) => {
                        loop {
                            match read_line_capped(&mut reader, MAX_HEADER_BYTES).await {
                                Ok(Some(t)) if t.as_slice() != b"\r\n" && t.as_slice() != b"\n" => continue,
                                _ => break,
                            }
                        }
                        break;
                    }
                    Ok(n) if body.len().saturating_add(n) <= MAX_BODY_BYTES => {
                        let mut chunk = vec![0u8; n];
                        if reader.read_exact(&mut chunk).await.is_err() {
                            body_err = Some(Response::err(400, "bad_chunk"));
                            break;
                        }
                        body.extend_from_slice(&chunk);
                        let mut crlf = [0u8; 2];
                        if reader.read_exact(&mut crlf).await.is_err() {
                            body_err = Some(Response::err(400, "bad_chunk"));
                            break;
                        }
                    }
                    _ => {
                        body_err = Some(Response::err(413, "payload_too_large"));
                        break;
                    }
                }
            }
        } else if let Some(cl) = headers.get("content-length") {
            match cl.trim().parse::<usize>() {
                Ok(n) if n > MAX_BODY_BYTES => body_err = Some(Response::err(413, "payload_too_large")),
                Ok(n) => {
                    body.resize(n, 0);
                    if reader.read_exact(&mut body).await.is_err() {
                        let mut r = Response::err(400, "incomplete_body");
                        r.close = true;
                        write_response(&mut wr, &r, false, false).await?;
                        break;
                    }
                }
                Err(_) => body_err = Some(Response::err(400, "invalid_content_length")),
            }
        }

        if let Some(mut r) = body_err {
            r.close = true;
            write_response(&mut wr, &r, false, false).await?;
            break;
        }

        let (path, query) = parse_target(parts[1]);
        let is_head = method == "HEAD";
        let dispatch_method = if is_head { "GET".to_string() } else { method };
        let req = Request { method: dispatch_method, path, query, headers, body, keep_alive };
        let mut resp = handle_request(&state, &req).await;
        resp.close = resp.close || !req.keep_alive;
        write_response(&mut wr, &resp, !resp.close, is_head).await?;
        if resp.close {
            break;
        }
    }
    Ok(())
}

async fn write_response<W: tokio::io::AsyncWrite + Unpin>(wr: &mut W, resp: &Response, keep_alive: bool, head_only: bool) -> std::io::Result<()> {
    let reason = match resp.status {
        200 => "OK",
        207 => "Multi-Status",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        501 => "Not Implemented",
        _ => "Status",
    };
    let mut head = format!("HTTP/1.1 {} {reason}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: {}\r\n",
        resp.status, resp.content_type, resp.body.len(), if keep_alive { "keep-alive" } else { "close" });
    for (k, v) in &resp.headers {
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    if head_only {
        wr.write_all(head.as_bytes()).await?;
    } else if resp.body.len() <= 131_072 {
        let mut buf = Vec::with_capacity(head.len() + resp.body.len());
        buf.extend_from_slice(head.as_bytes());
        buf.extend_from_slice(&resp.body);
        wr.write_all(&buf).await?;
    } else {
        wr.write_all(head.as_bytes()).await?;
        wr.write_all(&resp.body).await?;
    }
    wr.flush().await
}

fn parse_target(target: &str) -> (String, HashMap<String, String>) {
    let (raw_path, raw_q) = target.split_once('?').unwrap_or((target, ""));
    let path = crate::types::percent_decode(raw_path.split('#').next().unwrap_or(raw_path), true);
    let mut query = HashMap::new();
    for pair in raw_q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        query.insert(
            crate::types::percent_decode(k, true),
            crate::types::percent_decode(v, true),
        );
    }
    (path, query)
}

pub fn is_loopback_host(host_header: &str) -> bool {
    let raw = host_header.trim().to_ascii_lowercase();
    if raw.is_empty() {
        return false;
    }
    let host = if raw.starts_with('[') {
        match raw.find(']') {
            Some(end) => &raw[1..end],
            None => &raw[1..],
        }
    } else {
        raw.split(':').next().unwrap_or("")
    };
    host == "127.0.0.1" || host == "localhost" || host == "::1"
}

fn origin_is_loopback(origin: &str) -> bool {
    let o = origin.trim();
    let Some((_, rest)) = o.split_once("://") else { return false };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit('@').next().unwrap_or("");
    !authority.is_empty() && is_loopback_host(authority)
}

fn wants_binary_rl(req: &Request, body: &Value) -> bool {
    if req.headers.get("accept").map(|s| s.to_ascii_lowercase().contains("application/octet-stream")).unwrap_or(false) {
        return true;
    }
    body.get("binary").and_then(Value::as_bool).unwrap_or(false)
        || body.get("binaryFrame").and_then(Value::as_bool).unwrap_or(false)
        || body.get("binary_frame").and_then(Value::as_bool).unwrap_or(false)
        || body.get("obs_encoding").or_else(|| body.get("obsEncoding")).and_then(Value::as_str)
            .map(|s| s.trim().eq_ignore_ascii_case("binary")).unwrap_or(false)
}

fn parse_json_body(raw: &[u8]) -> Result<Value, Response> {
    if raw.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(json!({}));
    }
    match serde_json::from_slice::<Value>(raw) {
        Ok(v) if v.is_object() => Ok(v),
        _ => Err(Response::json(400, &json!({ "ok": false, "error": "invalid_json", "message": "request body must be a JSON object" }))),
    }
}

fn val_str<'a>(obj: &'a Value, key: &str) -> Option<&'a str> {
    obj.get(key).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty())
}

fn request_owner(req: &Request, body: &Value) -> String {
    for k in ["owner", "by", "user_id"] {
        if let Some(s) = val_str(body, k) {
            return s.to_string();
        }
    }
    for k in ["owner", "by", "user_id"] {
        if let Some(s) = req.query.get(k).map(|s| s.trim()).filter(|s| !s.is_empty()) {
            return s.to_string();
        }
    }
    for k in ["x-sandbox-owner", "x-phone-owner"] {
        if let Some(s) = req.headers.get(k).map(|s| s.trim()).filter(|s| !s.is_empty()) {
            return s.to_string();
        }
    }
    String::new()
}

fn flag_is_true(v: Option<&String>) -> bool {
    v.map(|s| s == "1" || s.eq_ignore_ascii_case("true")).unwrap_or(false)
}

fn body_flag_true(body: &Value, k: &str) -> bool {
    body.get(k).and_then(Value::as_bool).unwrap_or(false)
}

fn query_u32(query: &HashMap<String, String>, k: &str) -> u32 {
    query.get(k).and_then(|s| s.parse::<u32>().ok()).unwrap_or(0)
}

fn now_ms_u64() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

fn check_lease(fleet: &VmFleetManager, slot: &str, owner: &str) -> Option<Response> {
    fleet.check_lease_access(slot, owner).err().map(Response::api_err)
}

async fn handle_request(state: &GatewayState, req: &Request) -> Response {
    let fleet = &state.fleet;
    let host_ok = req.headers.get("host").map(|h| is_loopback_host(h)).unwrap_or(false);
    if !host_ok {
        return Response::err(403, "forbidden_host");
    }
    if req.headers.get("sec-fetch-site").map(|s| s.eq_ignore_ascii_case("cross-site")).unwrap_or(false) {
        return Response::err(403, "cross_site_forbidden");
    }
    if let Some(origin) = req.headers.get("origin").filter(|o| !o.is_empty()) {
        if !origin_is_loopback(origin) {
            return Response::err(403, "forbidden_origin");
        }
    }
    if matches!(req.method.as_str(), "POST" | "PUT" | "PATCH") {
        let ct = req.headers.get("content-type").map(|s| s.split(';').next().unwrap_or("").trim().to_ascii_lowercase()).unwrap_or_default();
        if matches!(ct.as_str(), "text/plain" | "application/x-www-form-urlencoded" | "multipart/form-data") {
            return Response::err(415, "unsupported_media_type");
        }
    }

    if req.method == "GET" && (req.path == "/ui" || req.path == "/ui/") {
        return Response::new(200, "text/html; charset=utf-8", UI_CONSOLE_HTML.as_bytes().to_vec())
            .header("Cache-Control", "no-store")
            .header("X-Content-Type-Options", "nosniff")
            .header("X-Frame-Options", "DENY")
            .header("Content-Security-Policy", UI_CSP);
    }

    if let Some(token) = std::env::var("MOBILE_SANDBOX_TOKEN").ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
        let is_public = req.path == "/health" || req.path == "/ui" || req.path == "/ui/";
        if !is_public {
            let presented = req.headers.get("x-sandbox-token")
                .or_else(|| req.headers.get("x-pa-gateway-token"))
                .cloned()
                .or_else(|| req.headers.get("authorization").and_then(|a| {
                    let a = a.trim();
                    if a.len() >= 7 && a[..7].eq_ignore_ascii_case("bearer ") { Some(a[7..].trim().to_string()) } else { None }
                }))
                .unwrap_or_default();
            if !token_eq(&presented, &token) {
                return Response::err(401, "unauthorized");
            }
        }
    }

    let method = req.method.as_str();
    let path = req.path.as_str();

    // ---- Host & unified 5-OS fleet routes ----
    if method == "GET" && path == "/host/probe" {
        return Response::json(200, &json!({ "ok": true, "host": fleet.probe_host() }));
    }
    if method == "GET" && path == "/vms" {
        let fresh = flag_is_true(req.query.get("fresh"));
        let report = fleet.get_fleet_status(fresh).await;
        return Response::json(200, &serde_json::to_value(report).unwrap_or_else(|_| json!({ "ok": true })));
    }
    if method == "GET" && path == "/vms/capabilities" {
        let slot = req.query.get("slot").map(|s| s.trim()).filter(|s| !s.is_empty());
        return Response::json(200, &fleet.get_capabilities(slot));
    }
    if method == "POST" && path == "/vms/claim" {
        let body = match parse_json_body(&req.body) { Ok(b) => b, Err(r) => return r };
        let slot = val_str(&body, "slot").or_else(|| req.query.get("slot").map(|s| s.as_str())).unwrap_or("").trim().to_string();
        let owner = val_str(&body, "by").map(str::to_string).unwrap_or_else(|| request_owner(req, &body));
        let purpose = val_str(&body, "purpose").unwrap_or("");
        let ttl_min = body.get("ttl_min").or_else(|| body.get("ttlMin")).and_then(Value::as_u64).unwrap_or(120);
        let force = body_flag_true(&body, "force");
        let r = fleet.claim_slot(&slot, &owner, purpose, ttl_min, force);
        let status = r.get("status").and_then(Value::as_u64).map(|s| s as u16)
            .unwrap_or(if r.get("ok").and_then(Value::as_bool) == Some(true) { 200 } else { 409 });
        return Response::json(status, &r);
    }
    if method == "POST" && path == "/vms/release" {
        let body = match parse_json_body(&req.body) { Ok(b) => b, Err(r) => return r };
        let slot = val_str(&body, "slot").unwrap_or("").to_string();
        let owner = val_str(&body, "by").map(str::to_string).unwrap_or_else(|| request_owner(req, &body));
        let force = body_flag_true(&body, "force");
        let r = fleet.release_slot(&slot, &owner, force);
        let ok = r.get("ok").and_then(Value::as_bool) == Some(true);
        if ok {
            fleet.clear_rl_slot(&slot);
        }
        let status = r.get("status").and_then(Value::as_u64).map(|s| s as u16).unwrap_or(if ok { 200 } else { 409 });
        return Response::json(status, &r);
    }
    if method == "GET" && (path == "/vms/frame" || path == "/vms/frame.png") {
        let slot = req.query.get("slot").map(|s| s.trim()).unwrap_or("");
        let owner = request_owner(req, &json!({}));
        if let Some(r) = check_lease(fleet, slot, &owner) {
            return r;
        }
        let format = req.query.get("format").map(|s| s.to_ascii_lowercase()).unwrap_or_else(|| "png".into());
        let width = query_u32(&req.query, "width");
        let height = query_u32(&req.query, "height");
        let fresh = flag_is_true(req.query.get("fresh"));
        let settle = flag_is_true(req.query.get("settle"));
        let som = flag_is_true(req.query.get("som"));
        let source = req.query.get("source").map(|s| s.as_str()).unwrap_or("auto");
        return match fleet.capture_slot_frame(slot, &format, width, height, fresh, settle, som, source).await {
            Ok(frame) => {
                let mut resp = Response::new(200, &frame.content_type, frame.buffer)
                    .header("Cache-Control", "no-store")
                    .header("X-VM-Slot", slot)
                    .header("X-Frame-Format", if frame.format.is_empty() { format.clone() } else { frame.format })
                    .header("X-Frame-Cached", if frame.cached { "1" } else { "0" })
                    .header("X-Frame-Transport", frame.transport)
                    .header("X-Frame-Width", frame.width.to_string())
                    .header("X-Frame-Height", frame.height.to_string());
                if !frame.frame_hash.is_empty() {
                    resp = resp.header("X-Frame-Hash", frame.frame_hash);
                }
                if frame.som || som {
                    resp = resp.header("X-Frame-Som", "1");
                }
                if let Some(vp) = frame.viewport {
                    resp = resp.header("X-Viewport-Width", vp.width.to_string())
                        .header("X-Viewport-Height", vp.height.to_string())
                        .header("X-Viewport-Unit", vp.unit);
                }
                resp
            }
            Err(e) => Response::api_err(e),
        };
    }
    if method == "POST" && path == "/vms/action" {
        let body = match parse_json_body(&req.body) { Ok(b) => b, Err(r) => return r };
        let slot = val_str(&body, "slot").or_else(|| req.query.get("slot").map(|s| s.as_str())).unwrap_or("");
        let owner = request_owner(req, &body);
        if let Some(r) = check_lease(fleet, slot, &owner) {
            return r;
        }
        return match fleet.exec_slot_action(slot, &body).await {
            Ok(out) => {
                let ok = out.get("ok").and_then(Value::as_bool).unwrap_or(true);
                let status = if !ok { out.get("status").and_then(Value::as_u64).unwrap_or(400) as u16 } else { 200 };
                Response::json(status, &out)
            }
            Err(e) => Response::api_err(e),
        };
    }
    if method == "POST" && path == "/vms/batch" {
        let body = match parse_json_body(&req.body) { Ok(b) => b, Err(r) => return r };
        let Some(ops) = body.get("ops").and_then(Value::as_array) else {
            return Response::json(400, &json!({ "ok": false, "error": "invalid_batch", "message": "ops must be an array" }));
        };
        let header_owner = request_owner(req, &body);
        for item in ops {
            let slot = val_str(item, "slot").unwrap_or("");
            let item_owner = val_str(item, "owner").or_else(|| val_str(item, "by")).unwrap_or(&header_owner);
            if let Some(r) = check_lease(fleet, slot, item_owner) {
                return r;
            }
        }
        let out = fleet.exec_batch(ops).await;
        let status = if out.get("ok").and_then(Value::as_bool) == Some(true) { 200 } else { 207 };
        return Response::json(status, &out);
    }
    if let Some(sub) = path.strip_prefix("/vms/env/") {
        if method == "GET" && sub == "stats" {
            return Response::json(200, &fleet.rl_stats());
        }
        if method == "GET" && sub == "trajectory" {
            let slot = req.query.get("slot").map(|s| s.trim()).unwrap_or("");
            let owner = request_owner(req, &json!({}));
            if let Some(r) = check_lease(fleet, slot, &owner) {
                return r;
            }
            return Response::json(200, &fleet.rl_trajectory(slot));
        }
        if method == "POST" && matches!(sub, "reset" | "step" | "observe") {
            let body = match parse_json_body(&req.body) { Ok(b) => b, Err(r) => return r };
            let slot = val_str(&body, "slot").or_else(|| req.query.get("slot").map(|s| s.as_str())).unwrap_or("");
            let owner = request_owner(req, &body);
            if let Some(r) = check_lease(fleet, slot, &owner) {
                return r;
            }
            let binary_out = wants_binary_rl(req, &body);
            let res = match sub {
                "reset" => fleet.rl_reset(slot, &body).await,
                "step" => fleet.rl_step(slot, &body).await,
                _ => fleet.rl_observe(slot, &body).await,
            };
            return match res {
                Ok(v) if binary_out => Response::binary_rl(200, v),
                Ok(v) => Response::json(200, &v),
                Err(e) => Response::api_err(e),
            };
        }
        if method == "POST" && sub == "batch" {
            let body = match parse_json_body(&req.body) { Ok(b) => b, Err(r) => return r };
            let Some(ops) = body.get("ops").and_then(Value::as_array) else {
                return Response::json(400, &json!({ "ok": false, "error": "invalid_batch", "message": "ops must be an array" }));
            };
            let header_owner = request_owner(req, &body);
            for item in ops {
                let slot = val_str(item, "slot").unwrap_or("");
                let item_owner = val_str(item, "owner").or_else(|| val_str(item, "by")).unwrap_or(&header_owner);
                if let Some(r) = check_lease(fleet, slot, item_owner) {
                    return r;
                }
            }
            let binary_out = wants_binary_rl(req, &body);
            let out = fleet.rl_batch(ops).await;
            let status = if out.get("ok").and_then(Value::as_bool) == Some(true) { 200 } else { 207 };
            return if binary_out { Response::binary_rl(status, out) } else { Response::json(status, &out) };
        }
    }

    // ---- Android legacy compat routes ----
    handle_legacy(state, req, method, path).await
}

fn token_eq(a: &str, b: &str) -> bool {
    let (ab, bb) = (a.as_bytes(), b.as_bytes());
    if ab.is_empty() || ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn legacy_requested_phone(req: &Request, body: &Value) -> String {
    val_str(body, "phone_id").or_else(|| val_str(body, "phone"))
        .or_else(|| req.query.get("phone_id").map(|s| s.as_str()).filter(|s| !s.is_empty()))
        .or_else(|| req.query.get("phone").map(|s| s.as_str()).filter(|s| !s.is_empty()))
        .or_else(|| req.headers.get("x-phone-id").map(|s| s.as_str()).filter(|s| !s.is_empty()))
        .or_else(|| req.headers.get("x-sandbox-phone").map(|s| s.as_str()).filter(|s| !s.is_empty()))
        .unwrap_or("").trim().to_string()
}

fn pick_legacy_slot(state: &GatewayState, req: &Request, body: &Value) -> Option<AndroidSlotSpec> {
    let slots = state.fleet.list_android_legacy_slots();
    let mut want = legacy_requested_phone(req, body);
    if want.is_empty() {
        let uid = val_str(body, "user_id").or_else(|| req.query.get("user_id").map(|s| s.as_str())).unwrap_or("");
        if !uid.is_empty() {
            if let Ok(st) = state.legacy.lock() {
                if let Some(bound) = st.user_bindings.get(uid) {
                    want = bound.clone();
                }
            }
        }
    }
    if want.is_empty() {
        return slots.into_iter().next();
    }
    let bare = want.strip_prefix("android-").unwrap_or(&want);
    slots.into_iter().find(|s| s.id == want || s.slot == want || s.id == bare)
}

async fn probe_slot_vm_state(fleet: &Arc<VmFleetManager>, id: &str) -> (bool, String) {
    let Some(client) = fleet.android_grpc_client(id) else {
        return (false, "OFFLINE".into());
    };
    match tokio::time::timeout(Duration::from_millis(1500), client.get_vm_state()).await {
        Ok(Ok(state)) if state.eq_ignore_ascii_case("RUNNING") || state == "1" => (true, if state == "1" { "RUNNING".into() } else { state }),
        Ok(Ok(state)) => (true, state),
        _ => (false, "OFFLINE".into()),
    }
}

async fn handle_legacy(state: &GatewayState, req: &Request, method: &str, path: &str) -> Response {
    let fleet = &state.fleet;

    if method == "GET" && path == "/health" {
        let slots = fleet.list_android_legacy_slots();
        let mut handles = Vec::with_capacity(slots.len());
        for s in &slots {
            let f = fleet.clone();
            let id = s.id.clone();
            handles.push(tokio::spawn(async move { probe_slot_vm_state(&f, &id).await }));
        }
        let mut probes = Vec::with_capacity(slots.len());
        for (s, h) in slots.iter().zip(handles) {
            let (ready, vm_state) = h.await.unwrap_or((false, "OFFLINE".into()));
            probes.push((s, ready, vm_state));
        }
        let requested = legacy_requested_phone(req, &json!({}));
        let req_bare = requested.strip_prefix("android-").unwrap_or(&requested);
        let selected = probes.iter().find(|(s, _, _)| !requested.is_empty() && (s.id == requested || s.slot == requested || s.id == req_bare))
            .or_else(|| probes.iter().find(|(_, ready, st)| *ready && st == "RUNNING"))
            .or_else(|| probes.iter().find(|(_, ready, _)| *ready))
            .or_else(|| probes.first());
        let online = probes.iter().filter(|(_, r, _)| *r).count();
        let (phone_id, emulator_ready, vm_state, width, height) = match selected {
            Some((s, r, st)) => (s.id.clone(), *r, st.clone(), s.width, s.height),
            None => (String::new(), false, "OFFLINE".to_string(), 0, 0),
        };
        let list: Vec<Value> = probes.iter().map(|(s, r, st)| json!({ "phone_id": s.id, "ready": r, "vm_state": st })).collect();
        return Response::json(200, &json!({
            "ok": true,
            "runtime": "rust",
            "version": VERSION,
            "phone_id": phone_id,
            "emulator_ready": emulator_ready,
            "vm_state": vm_state,
            "width": width,
            "height": height,
            "fleet_online": online,
            "fleet_offline": probes.len().saturating_sub(online),
            "fleet_size": probes.len(),
            "slots": list,
        }));
    }

    if method == "GET" && path == "/fleet" {
        let slots = fleet.list_android_legacy_slots();
        let mut phones = Vec::with_capacity(slots.len());
        let default_phone = slots.first().map(|s| s.id.clone()).unwrap_or_default();
        for s in &slots {
            let (_, vm_state) = probe_slot_vm_state(fleet, &s.id).await;
            phones.push(json!({
                "id": s.id, "avd": s.avd, "width": s.width, "height": s.height, "vm_state": vm_state,
            }));
        }
        return Response::json(200, &json!({ "ok": true, "default_phone": default_phone, "phones": phones }));
    }

    if method == "POST" && path == "/fleet/assign" {
        let body = match parse_json_body(&req.body) { Ok(b) => b, Err(r) => return r };
        let uid = val_str(&body, "user_id").or_else(|| val_str(&body, "owner")).unwrap_or("");
        if uid.is_empty() || uid.len() > 64 || !uid.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')) {
            return Response::json(400, &json!({ "ok": false, "error": "invalid_user_id" }));
        }
        let exclusive = body_flag_true(&body, "exclusive");
        let now = now_ms_u64();
        let ttl_ms = body.get("ttl_ms").and_then(Value::as_u64).unwrap_or(600_000).clamp(5_000, 3_600_000);
        let force = body_flag_true(&body, "force_reclaim") || body_flag_true(&body, "force");
        let hint = val_str(&body, "phone_id").or_else(|| val_str(&body, "phone")).unwrap_or("").to_string();
        let slots = fleet.list_android_legacy_slots();
        let mut st = state.legacy.lock().unwrap_or_else(|e| e.into_inner());
        st.exclusive_leases.retain(|_, (_, exp)| *exp > now);

        let target = if exclusive && !hint.is_empty() {
            slots.iter().find(|s| s.id == hint || s.slot == hint).cloned()
        } else if exclusive {
            slots.iter().find(|s| st.exclusive_leases.get(&s.id).map(|(o, _)| o == uid).unwrap_or(false)).cloned()
                .or_else(|| slots.iter().find(|s| !st.exclusive_leases.contains_key(&s.id)).cloned())
        } else {
            let bound = st.user_bindings.get(uid).cloned();
            bound.and_then(|bid| slots.iter().find(|s| s.id == bid).cloned())
                .or_else(|| {
                    let used: Vec<&str> = st.user_bindings.values().map(|s| s.as_str()).collect();
                    slots.iter().find(|s| !st.exclusive_leases.contains_key(&s.id) && !used.contains(&s.id.as_str())).cloned()
                        .or_else(|| slots.iter().find(|s| !st.exclusive_leases.contains_key(&s.id)).cloned())
                })
        };
        let Some(target) = target else {
            return Response::json(if hint.is_empty() { 409 } else { 404 }, &json!({ "ok": false, "error": if hint.is_empty() { "no_free_slot" } else { "phone_not_found" } }));
        };
        if exclusive {
            if let Some((owner, exp)) = st.exclusive_leases.get(&target.id) {
                if owner != uid && !force {
                    return Response::json(409, &json!({ "ok": false, "error": "slot_reserved", "phone_id": target.id, "owner": owner, "expires_at": exp }));
                }
            }
            let lease_owner = if val_str(&body, "by").is_some() { val_str(&body, "by").unwrap_or(uid) } else { uid };
            if !force {
                if let Err(e) = fleet.check_lease_access(&target.slot, lease_owner) {
                    return Response::api_err(e);
                }
            }
            let exp = now + ttl_ms;
            st.exclusive_leases.insert(target.id.clone(), (uid.to_string(), exp));
            st.user_bindings.insert(uid.to_string(), target.id.clone());
            return Response::json(200, &json!({ "ok": true, "user_id": uid, "phone_id": target.id, "exclusive": true, "expires_at": exp, "shared": false }));
        }
        st.user_bindings.insert(uid.to_string(), target.id.clone());
        let shared = st.exclusive_leases.get(&target.id).map(|(o, _)| o != uid).unwrap_or(false);
        return Response::json(200, &json!({ "ok": true, "user_id": uid, "phone_id": target.id, "exclusive": false, "shared": shared }));
    }

    if method == "POST" && path == "/fleet/release" {
        let body = match parse_json_body(&req.body) { Ok(b) => b, Err(r) => return r };
        let owner = request_owner(req, &body);
        let pid = val_str(&body, "phone_id").or_else(|| val_str(&body, "phone")).unwrap_or("").to_string();
        let force = body_flag_true(&body, "force");
        let slots = fleet.list_android_legacy_slots();
        let mut st = state.legacy.lock().unwrap_or_else(|e| e.into_inner());
        let target = if !pid.is_empty() {
            slots.iter().find(|s| s.id == pid || s.slot == pid)
        } else {
            slots.iter().find(|s| st.exclusive_leases.get(&s.id).map(|(o, _)| o == &owner).unwrap_or(false))
                .or_else(|| st.user_bindings.get(&owner).and_then(|bid| slots.iter().find(|s| &s.id == bid)))
        };
        let Some(target) = target else {
            return Response::json(404, &json!({ "ok": false, "error": "phone_not_found" }));
        };
        if !force {
            if let Some((lease_owner, _)) = st.exclusive_leases.get(&target.id) {
                if !owner.is_empty() && lease_owner != &owner {
                    return Response::json(409, &json!({ "ok": false, "error": "slot_reserved", "phone_id": target.id, "owner": lease_owner }));
                }
            }
            if let Some(r) = check_lease(fleet, &target.slot, &owner) {
                return r;
            }
        }
        st.exclusive_leases.remove(&target.id);
        st.user_bindings.retain(|_, v| v != &target.id);
        fleet.clear_rl_slot(&target.slot);
        return Response::json(200, &json!({ "ok": true, "phone_id": target.id, "released": true }));
    }

    let known_legacy = matches!(path,
        "/capabilities" | "/frame.png" | "/frame" | "/hierarchy" | "/touch" | "/key" | "/clipboard" |
        "/launch" | "/apps" | "/apps/action" | "/snapshot" | "/power" | "/verify" | "/device/status" |
        "/env/reset" | "/env/step" | "/env/observe" | "/env/batch" | "/env/trajectory" | "/env/stats");
    if !known_legacy {
        let is_node_only_legacy = matches!(path,
            "/sms/send" | "/sms/inbox" | "/persona" |
            "/notifications" | "/notifications/clear" |
            "/logcat" | "/logcat/clear" | "/logcat/crashes" |
            "/agent/run" |
            "/device/battery" | "/device/gps" | "/device/fingerprint" | "/device/phone" |
            "/device/network" | "/device/orientation" | "/device/brightness" |
            "/device/posture" | "/device/animations" | "/device/sensor" | "/device/physical");
        if is_node_only_legacy {
            return Response::json(501, &json!({
                "ok": false,
                "error": "node_gateway_only_route",
                "route": path,
                "message": format!("legacy Android route {path} is only implemented in the Node gateway (src/gateway.mjs); use /vms/* 5-platform routes or start the Node gateway"),
            }));
        }
        return Response::json(404, &json!({ "ok": false, "error": "not_found" }));
    }

    let mut body = Value::Null;
    if matches!(method, "POST" | "PUT" | "PATCH") {
        body = match parse_json_body(&req.body) { Ok(b) => b, Err(r) => return r };
    }
    let req_owner = request_owner(req, &body);
    let Some(spec) = pick_legacy_slot(state, req, &body) else {
        return Response::json(404, &json!({ "ok": false, "error": "phone_not_found" }));
    };
    let slot = spec.slot.as_str();

    if path == "/env/stats" && method == "GET" {
        return Response::json(200, &fleet.rl_stats());
    }
    if let Some(r) = check_lease(fleet, slot, &req_owner) {
        return r;
    }

    match (method, path) {
        ("GET", "/capabilities") => {
            let mut out = fleet.get_capabilities(Some(slot)).as_object().cloned().unwrap_or_default();
            out.insert("phone_id".into(), json!(spec.id));
            out.insert("width".into(), json!(spec.width));
            out.insert("height".into(), json!(spec.height));
            Response::json(200, &Value::Object(out))
        }
        ("GET", "/frame.png") | ("GET", "/frame") => {
            let format = req.query.get("format").map(|s| s.to_ascii_lowercase()).unwrap_or_else(|| "png".into());
            let width = query_u32(&req.query, "width");
            let height = query_u32(&req.query, "height");
            let fresh = flag_is_true(req.query.get("fresh"));
            let settle = flag_is_true(req.query.get("settle"));
            let som = flag_is_true(req.query.get("som"));
            let source = req.query.get("source").map(|s| s.as_str()).unwrap_or("auto");
            match fleet.capture_slot_frame(slot, &format, width, height, fresh, settle, som, source).await {
                Ok(frame) => {
                    let mut resp = Response::new(200, &frame.content_type, frame.buffer)
                        .header("Cache-Control", "no-store")
                        .header("X-VM-Slot", slot)
                        .header("X-Frame-Format", frame.format)
                        .header("X-Frame-Width", frame.width.to_string())
                        .header("X-Frame-Height", frame.height.to_string())
                        .header("X-Frame-Cached", if frame.cached { "1" } else { "0" });
                    if let Some(vp) = frame.viewport {
                        resp = resp.header("X-Viewport-Width", vp.width.to_string())
                            .header("X-Viewport-Height", vp.height.to_string())
                            .header("X-Viewport-Unit", vp.unit);
                    }
                    resp
                }
                Err(e) => Response::api_err(e),
            }
        }
        ("GET", "/hierarchy") => {
            let max = req.query.get("max").and_then(|s| s.parse::<usize>().ok()).unwrap_or(60).min(2000);
            if let Some(shell) = fleet.android_adb_shell(&spec.id) {
                return match shell.dump_ui_hierarchy(max).await {
                    Ok((elements, _xml)) => {
                        let count = elements.len();
                        Response::json(200, &json!({
                            "ok": true, "phone_id": spec.id, "count": count, "method": "uiautomator",
                            "elements": serde_json::to_value(elements).unwrap_or_else(|_| json!([])),
                        }))
                    }
                    Err(e) => Response::json(503, &json!({ "ok": false, "error": "hierarchy_failed", "message": e })),
                };
            }
            match fleet.exec_slot_action(slot, &json!({ "action": "snapshot" })).await {
                Ok(out) => Response::json(200, &out),
                Err(e) => Response::api_err(e),
            }
        }
        ("POST", "/touch") => {
            let mut p = body.as_object().cloned().unwrap_or_default();
            let act = val_str(&body, "action").unwrap_or("tap").to_string();
            p.insert("action".into(), json!(act));
            match fleet.exec_slot_action(slot, &Value::Object(p)).await {
                Ok(out) => Response::json(200, &out),
                Err(e) => Response::api_err(e),
            }
        }
        ("POST", "/key") => {
            let mut p = body.as_object().cloned().unwrap_or_default();
            if val_str(&body, "text").is_some() {
                p.insert("action".into(), json!("type"));
            } else {
                let key = map_key_name(val_str(&body, "key").unwrap_or(""));
                if key.is_empty() {
                    return Response::json(400, &json!({ "ok": false, "error": "missing_key" }));
                }
                p.insert("action".into(), json!("key"));
                p.insert("key".into(), json!(key));
            }
            match fleet.exec_slot_action(slot, &Value::Object(p)).await {
                Ok(mut out) => {
                    if let Some(obj) = out.as_object_mut() { obj.entry("phone_id").or_insert(json!(spec.id)); }
                    Response::json(200, &out)
                }
                Err(e) => Response::api_err(e),
            }
        }
        ("GET", "/clipboard") => {
            if let Some(grpc) = fleet.android_grpc_client(&spec.id) {
                return match grpc.get_clipboard().await {
                    Ok(text) => Response::json(200, &json!({ "ok": true, "phone_id": spec.id, "text": text })),
                    Err(e) => Response::json(503, &json!({ "ok": false, "error": "clipboard_failed", "message": e })),
                };
            }
            match fleet.exec_slot_action(slot, &json!({ "action": "clipboard", "operation": "get" })).await {
                Ok(out) => Response::json(200, &out),
                Err(e) => Response::api_err(e),
            }
        }
        ("POST", "/clipboard") => {
            let text = val_str(&body, "text").unwrap_or("");
            if let Some(grpc) = fleet.android_grpc_client(&spec.id) {
                return match grpc.set_clipboard(text).await {
                    Ok(()) => {
                        fleet.invalidate_frame_cache(slot);
                        Response::json(200, &json!({ "ok": true, "phone_id": spec.id }))
                    }
                    Err(e) => Response::json(503, &json!({ "ok": false, "error": "clipboard_failed", "message": e })),
                };
            }
            match fleet.exec_slot_action(slot, &json!({ "action": "clipboard", "operation": "set", "text": text })).await {
                Ok(out) => Response::json(200, &out),
                Err(e) => Response::api_err(e),
            }
        }
        ("POST", "/launch") => {
            let mut p = body.as_object().cloned().unwrap_or_default();
            p.insert("action".into(), json!("launch"));
            match fleet.exec_slot_action(slot, &Value::Object(p)).await {
                Ok(out) => {
                    fleet.invalidate_frame_cache(slot);
                    Response::json(200, &out)
                }
                Err(e) => Response::api_err(e),
            }
        }
        ("GET", "/apps") => {
            let scope = req.query.get("scope").map(|s| s.as_str()).unwrap_or("third-party");
            match fleet.exec_slot_action(slot, &json!({ "action": "apps", "scope": scope })).await {
                Ok(out) => Response::json(200, &out),
                Err(e) => Response::api_err(e),
            }
        }
        ("POST", "/apps/action") => {
            let mut p = body.as_object().cloned().unwrap_or_default();
            if val_str(&body, "action").is_none() {
                return Response::json(400, &json!({ "ok": false, "error": "invalid_action" }));
            }
            let act = val_str(&body, "action").unwrap_or("").to_string();
            p.insert("app_action".into(), json!(act));
            p.insert("action".into(), json!("apps"));
            match fleet.exec_slot_action(slot, &Value::Object(p)).await {
                Ok(out) => Response::json(200, &out),
                Err(e) => Response::api_err(e),
            }
        }
        ("GET", "/device/status") => {
            match fleet.exec_slot_action(slot, &json!({ "action": "status" })).await {
                Ok(out) => Response::json(200, &out),
                Err(e) => Response::api_err(e),
            }
        }
        ("POST", "/snapshot") => {
            let action = val_str(&body, "action").unwrap_or("list").to_ascii_lowercase();
            let name = val_str(&body, "name").unwrap_or("").to_string();
            if action != "list" && (name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))) {
                return Response::json(400, &json!({ "ok": false, "error": "invalid_snapshot_name" }));
            }
            if !matches!(action.as_str(), "list" | "save" | "load" | "delete") {
                return Response::json(400, &json!({ "ok": false, "error": "invalid_action" }));
            }
            if let Some(grpc) = fleet.android_grpc_client(&spec.id) {
                let res: Result<Value, String> = match action.as_str() {
                    "list" => grpc.list_snapshots().await.map(|s| json!({ "ok": true, "snapshots": s })),
                    "save" => grpc.save_snapshot(&name).await.map(|_| json!({ "ok": true, "action": action, "snapshot_id": name })),
                    "load" => grpc.load_snapshot(&name).await.map(|_| json!({ "ok": true, "action": action, "snapshot_id": name })),
                    _ => grpc.delete_snapshot(&name).await.map(|_| json!({ "ok": true, "action": action, "snapshot_id": name })),
                };
                return match res {
                    Ok(v) => {
                        if action != "list" { fleet.invalidate_frame_cache(slot); }
                        Response::json(200, &v)
                    }
                    Err(e) => Response::json(500, &json!({ "ok": false, "error": "snapshot_failed", "message": e })),
                };
            }
            match fleet.exec_slot_action(slot, &json!({ "action": "checkpoint", "op": action, "name": name })).await {
                Ok(out) => Response::json(200, &out),
                Err(e) => Response::api_err(e),
            }
        }
        ("POST", "/power") => {
            let state_str = val_str(&body, "state").unwrap_or("").to_ascii_lowercase();
            if !matches!(state_str.as_str(), "pause" | "resume" | "recover") {
                return Response::json(400, &json!({ "ok": false, "error": "invalid_state" }));
            }
            if let Some(grpc) = fleet.android_grpc_client(&spec.id) {
                let target = if state_str == "pause" { 3 } else { 1 };
                return match grpc.set_vm_state(target).await {
                    Ok(()) => {
                        fleet.invalidate_frame_cache(slot);
                        Response::json(200, &json!({ "ok": true, "vm_state": if state_str == "pause" { "PAUSED" } else { "RUNNING" } }))
                    }
                    Err(e) => Response::json(503, &json!({ "ok": false, "error": "power_failed", "message": e })),
                };
            }
            match fleet.exec_slot_action(slot, &json!({ "action": "power", "state": state_str })).await {
                Ok(out) => Response::json(200, &out),
                Err(e) => Response::api_err(e),
            }
        }
        ("POST", "/verify") => {
            let mut p = body.as_object().cloned().unwrap_or_default();
            p.insert("action".into(), json!("verify"));
            match fleet.exec_slot_action(slot, &Value::Object(p)).await {
                Ok(out) => Response::json(200, &out),
                Err(e) => Response::api_err(e),
            }
        }
        ("POST", "/env/reset") | ("POST", "/env/step") | ("POST", "/env/observe") => {
            let binary_out = wants_binary_rl(req, &body);
            let res = match path {
                "/env/reset" => fleet.rl_reset(slot, &body).await,
                "/env/step" => fleet.rl_step(slot, &body).await,
                _ => fleet.rl_observe(slot, &body).await,
            };
            match res {
                Ok(v) if binary_out => Response::binary_rl(200, v),
                Ok(v) => Response::json(200, &v),
                Err(e) => Response::api_err(e),
            }
        }
        ("POST", "/env/batch") => {
            let Some(raw_ops) = body.get("ops").and_then(Value::as_array).filter(|a| !a.is_empty()) else {
                return Response::json(400, &json!({ "ok": false, "error": "invalid_batch", "message": "ops must be a non-empty array" }));
            };
            let mut ops = Vec::with_capacity(raw_ops.len());
            let mut seen = std::collections::HashSet::new();
            for item in raw_ops {
                let target = pick_legacy_slot(state, req, item);
                let Some(t) = target else {
                    return Response::json(404, &json!({ "ok": false, "error": "phone_not_found" }));
                };
                if !seen.insert(t.slot.clone()) {
                    return Response::json(400, &json!({ "ok": false, "error": "duplicate_slot_in_batch", "phone_id": t.id }));
                }
                let item_owner = val_str(item, "owner").or_else(|| val_str(item, "by")).unwrap_or(&req_owner);
                if let Some(r) = check_lease(fleet, &t.slot, item_owner) {
                    return r;
                }
                let mut m = item.as_object().cloned().unwrap_or_else(Map::new);
                m.insert("slot".into(), json!(t.slot));
                ops.push(Value::Object(m));
            }
            let binary_out = wants_binary_rl(req, &body);
            let out = fleet.rl_batch(&ops).await;
            let status = if out.get("ok").and_then(Value::as_bool) == Some(true) { 200 } else { 207 };
            if binary_out { Response::binary_rl(status, out) } else { Response::json(status, &out) }
        }
        ("GET", "/env/trajectory") => Response::json(200, &fleet.rl_trajectory(slot)),
        _ => Response::json(404, &json!({ "ok": false, "error": "not_found" })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpStream;

    async fn spawn_test_server() -> (SocketAddr, JoinHandle<()>) {
        let mut cfg = FleetConfig::load(None, None);
        cfg.leases_file = format!("/data01/tmp/ms-test-leases-{}.json", uuid::Uuid::new_v4());
        let fleet = Arc::new(VmFleetManager::new(cfg));
        start_gateway_server(fleet, "127.0.0.1", 0).await.expect("bind gateway")
    }

    async fn read_one_response(reader: &mut BufReader<TcpStream>) -> (u16, HashMap<String, String>, Vec<u8>) {
        let mut status_line = String::new();
        reader.read_line(&mut status_line).await.unwrap();
        assert!(status_line.starts_with("HTTP/1.1 "), "bad status line: {status_line:?}");
        let status: u16 = status_line.split_whitespace().nth(1).unwrap().parse().unwrap();
        let mut headers = HashMap::new();
        loop {
            let mut l = String::new();
            reader.read_line(&mut l).await.unwrap();
            let l = l.trim_end_matches(['\r', '\n']);
            if l.is_empty() {
                break;
            }
            let (k, v) = l.split_once(':').unwrap();
            headers.insert(k.to_ascii_lowercase(), v.trim().to_string());
        }
        let len: usize = headers.get("content-length").and_then(|s| s.parse().ok()).unwrap_or(0);
        let mut body = vec![0u8; len];
        reader.read_exact(&mut body).await.unwrap();
        (status, headers, body)
    }

    async fn raw_exchange(addr: SocketAddr, raw: &str) -> (u16, HashMap<String, String>, Vec<u8>) {
        let stream = TcpStream::connect(addr).await.unwrap();
        let mut reader = BufReader::new(stream);
        reader.get_mut().write_all(raw.as_bytes()).await.unwrap();
        let out = read_one_response(&mut reader).await;
        out
    }

    #[tokio::test]
    async fn test_ui_console_served_with_strict_security_headers() {
        let (addr, handle) = spawn_test_server().await;
        let (status, headers, body) = raw_exchange(addr, "GET /ui HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").await;
        assert_eq!(status, 200);
        assert!(headers.get("content-type").unwrap().starts_with("text/html"));
        assert_eq!(headers.get("x-frame-options").map(String::as_str), Some("DENY"));
        let csp = headers.get("content-security-policy").unwrap();
        assert!(csp.contains("default-src 'self'"));
        assert!(csp.contains("frame-ancestors 'none'"));
        let html = String::from_utf8_lossy(&body);
        assert!(html.contains("Mobile Sandbox"));
        assert!(!html.contains("Gateway Token"));
        assert!(!html.contains("Authorization"));
        handle.abort();
    }

    #[tokio::test]
    async fn test_security_guards_host_origin_sec_fetch_and_content_type() {
        let (addr, handle) = spawn_test_server().await;
        let (s, _, b) = raw_exchange(addr, "GET /health HTTP/1.1\r\nHost: evil.com\r\nConnection: close\r\n\r\n").await;
        assert_eq!(s, 403);
        assert_eq!(serde_json::from_slice::<Value>(&b).unwrap()["error"], "forbidden_host");

        let (s, _, b) = raw_exchange(addr, "GET /health HTTP/1.1\r\nHost: localhost\r\nOrigin: http://evil.com\r\nConnection: close\r\n\r\n").await;
        assert_eq!(s, 403);
        assert_eq!(serde_json::from_slice::<Value>(&b).unwrap()["error"], "forbidden_origin");

        let (s, _, b) = raw_exchange(addr, "GET /health HTTP/1.1\r\nHost: 127.0.0.1:1\r\nSec-Fetch-Site: cross-site\r\nConnection: close\r\n\r\n").await;
        assert_eq!(s, 403);
        assert_eq!(serde_json::from_slice::<Value>(&b).unwrap()["error"], "cross_site_forbidden");

        let payload = br#"{"slot":"android-u1"}"#;
        let raw = format!("POST /vms/action HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", payload.len());
        let stream = TcpStream::connect(addr).await.unwrap();
        let mut r = BufReader::new(stream);
        r.get_mut().write_all(raw.as_bytes()).await.unwrap();
        r.get_mut().write_all(payload).await.unwrap();
        let (s, _, b) = read_one_response(&mut r).await;
        assert_eq!(s, 415);
        assert_eq!(serde_json::from_slice::<Value>(&b).unwrap()["error"], "unsupported_media_type");
        handle.abort();
    }

    #[tokio::test]
    async fn test_capabilities_all_five_platforms() {
        let (addr, handle) = spawn_test_server().await;
        let (status, _, body) = raw_exchange(addr, "GET /vms/capabilities HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await;
        assert_eq!(status, 200);
        let v: Value = serde_json::from_slice(&body).unwrap();
        for p in ["android", "ios", "macos", "windows", "linux"] {
            assert!(v["platforms"].get(p).is_some(), "missing platform {p}: {v}");
        }
        handle.abort();
    }

    #[tokio::test]
    async fn test_health_and_env_stats_keep_alive_reuse() {
        let (addr, handle) = spawn_test_server().await;
        let stream = TcpStream::connect(addr).await.unwrap();
        let mut reader = BufReader::new(stream);
        reader.get_mut().write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").await.unwrap();
        let (s1, h1, b1) = read_one_response(&mut reader).await;
        assert_eq!(s1, 200);
        assert_eq!(h1.get("connection").map(String::as_str), Some("keep-alive"));
        let v1: Value = serde_json::from_slice(&b1).unwrap();
        assert_eq!(v1["ok"], true);
        assert_eq!(v1["runtime"], "rust");
        assert!(v1.get("fleet_size").is_some());

        reader.get_mut().write_all(b"GET /vms/env/stats HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").await.unwrap();
        let (s2, h2, b2) = read_one_response(&mut reader).await;
        assert_eq!(s2, 200);
        assert_eq!(h2.get("connection").map(String::as_str), Some("close"));
        let v2: Value = serde_json::from_slice(&b2).unwrap();
        assert!(v2.is_object() && v2.get("ok").is_some());
        handle.abort();
    }

    #[tokio::test]
    async fn test_unknown_route_returns_404_not_found() {
        let (addr, handle) = spawn_test_server().await;
        let (status, _, body) = raw_exchange(addr, "GET /nonexistent HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").await;
        assert_eq!(status, 404);
        assert_eq!(serde_json::from_slice::<Value>(&body).unwrap()["error"], "not_found");

        let (s501, _, b501) = raw_exchange(addr, "GET /sms/inbox HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").await;
        assert_eq!(s501, 501);
        let v501 = serde_json::from_slice::<Value>(&b501).unwrap();
        assert_eq!(v501["error"], "node_gateway_only_route");
        assert_eq!(v501["route"], "/sms/inbox");
        handle.abort();
    }

    #[tokio::test]
    async fn test_head_requests_return_headers_without_body() {
        let (addr, handle) = spawn_test_server().await;
        for path in ["/ui", "/health", "/vms/capabilities"] {
            let stream = TcpStream::connect(addr).await.unwrap();
            let mut reader = BufReader::new(stream);
            let req = format!("HEAD {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
            reader.get_mut().write_all(req.as_bytes()).await.unwrap();
            let mut status_line = String::new();
            reader.read_line(&mut status_line).await.unwrap();
            assert!(status_line.starts_with("HTTP/1.1 200 "), "HEAD {path} failed: {status_line:?}");
            let mut cl = 0usize;
            loop {
                let mut l = String::new();
                reader.read_line(&mut l).await.unwrap();
                let t = l.trim_end_matches(['\r', '\n']);
                if t.is_empty() { break; }
                if let Some((k, v)) = t.split_once(':') {
                    if k.eq_ignore_ascii_case("content-length") {
                        cl = v.trim().parse().unwrap_or(0);
                    }
                }
            }
            assert!(cl > 0, "HEAD {path} must report positive Content-Length");
            let mut leftover = Vec::new();
            reader.read_to_end(&mut leftover).await.unwrap();
            assert!(leftover.is_empty(), "HEAD {path} must not send response body");
        }
        handle.abort();
    }
}
