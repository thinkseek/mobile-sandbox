#![allow(dead_code)]

//! Android sandbox driver: zero-protoc protobuf wire codec, native HTTP/2 gRPC client
//! (`EmulatorController` + `SnapshotService`), persistent ADB shell, fast UI hierarchy parser
//! and high-level helpers matching `src/grpc_client.mjs`, `src/adb_shell.mjs`,
//! `src/fast_hierarchy.mjs`, `src/hybrid_perception.mjs` and `src/driver_android.mjs`.

use crate::types::{ApiError, UiElement};
use bytes::Bytes;
use http::{HeaderMap, Method, Request};
use serde_json::{json, Value};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use std::process::Stdio;
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::Mutex;

const EC: &str = "/android.emulation.control.EmulatorController";
const SS: &str = "/android.emulation.control.SnapshotService";
const MAX_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
const MAX_XML_BYTES: usize = 4 * 1024 * 1024;
const UI_DAEMON_JAR: &str = "/data/local/tmp/ms-ui-daemon.jar";
const UI_DAEMON_CMD: &str = "ANDROID_DATA=/data/local/tmp CLASSPATH=/system/framework/uiautomator.jar:/data/local/tmp/ms-ui-daemon.jar exec app_process /system/bin MsUiDaemon";
const UI_DUMP_REMOTE_FILE: &str = "/data/local/tmp/ms-ui.xml";

// ---------- Protobuf wire codec ----------

pub fn encode_varint(mut value: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(10);
    loop {
        if value < 0x80 {
            out.push(value as u8);
            break;
        }
        out.push(((value & 0x7f) as u8) | 0x80);
        value >>= 7;
    }
    out
}

/// Decodes a varint at `offset`, returning `(value, next_offset)`.
pub fn decode_varint(buf: &[u8], offset: usize) -> Result<(u64, usize), String> {
    let mut result: u64 = 0;
    let mut shift: u32 = 0;
    let mut pos = offset;
    while pos < buf.len() {
        let b = buf[pos];
        pos += 1;
        if shift == 63 && (b & 0x7e) != 0 {
            return Err("protobuf varint overflow".into());
        }
        result |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            return Ok((result, pos));
        }
        shift += 7;
        if shift > 63 {
            return Err("protobuf varint overflow".into());
        }
    }
    Err("truncated protobuf varint".into())
}

pub fn encode_field_varint(field: u32, value: u64, emit_zero: bool) -> Vec<u8> {
    if value == 0 && !emit_zero {
        return Vec::new();
    }
    let mut out = encode_varint(((field as u64) << 3) | 0);
    out.extend(encode_varint(value));
    out
}

fn encode_field_i32(field: u32, value: i32, emit_zero: bool) -> Vec<u8> {
    encode_field_varint(field, (value as i64) as u64, emit_zero)
}

pub fn encode_field_bytes(field: u32, bytes: &[u8]) -> Vec<u8> {
    let mut out = encode_varint(((field as u64) << 3) | 2);
    out.extend(encode_varint(bytes.len() as u64));
    out.extend_from_slice(bytes);
    out
}

pub fn encode_field_string(field: u32, s: &str) -> Vec<u8> {
    if s.is_empty() {
        return Vec::new();
    }
    encode_field_bytes(field, s.as_bytes())
}

pub fn encode_field_bool(field: u32, value: bool, emit_false: bool) -> Vec<u8> {
    if !value && !emit_false {
        return Vec::new();
    }
    encode_field_varint(field, if value { 1 } else { 0 }, true)
}

pub fn encode_field_double(field: u32, value: f64, emit_zero: bool) -> Vec<u8> {
    if value == 0.0 && !emit_zero {
        return Vec::new();
    }
    let mut out = encode_varint(((field as u64) << 3) | 1);
    out.extend_from_slice(&value.to_le_bytes());
    out
}

pub fn decode_double(bytes: &[u8]) -> f64 {
    if bytes.len() >= 8 {
        f64::from_le_bytes(bytes[..8].try_into().unwrap())
    } else {
        0.0
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ProtoField<'a> {
    pub field: u32,
    pub wire_type: u8,
    pub varint: u64,
    pub bytes: &'a [u8],
}

pub fn parse_proto_fields(buf: &[u8]) -> Result<Vec<ProtoField<'_>>, String> {
    let mut fields = Vec::new();
    let mut offset = 0usize;
    while offset < buf.len() {
        let (tag, next) = decode_varint(buf, offset)?;
        offset = next;
        let field = (tag >> 3) as u32;
        let wire_type = (tag & 0x7) as u8;
        match wire_type {
            0 => {
                let (value, next) = decode_varint(buf, offset)?;
                offset = next;
                fields.push(ProtoField { field, wire_type, varint: value, bytes: &[] });
            }
            1 => {
                let end = offset.checked_add(8).filter(|e| *e <= buf.len()).ok_or("truncated fixed protobuf field")?;
                fields.push(ProtoField { field, wire_type, varint: 0, bytes: &buf[offset..end] });
                offset = end;
            }
            2 => {
                let (len, next) = decode_varint(buf, offset)?;
                offset = next;
                let len = usize::try_from(len).map_err(|_| "protobuf length overflow".to_string())?;
                let end = offset.checked_add(len).filter(|e| *e <= buf.len()).ok_or("truncated length-delimited field")?;
                fields.push(ProtoField { field, wire_type, varint: 0, bytes: &buf[offset..end] });
                offset = end;
            }
            5 => {
                let end = offset.checked_add(4).filter(|e| *e <= buf.len()).ok_or("truncated fixed protobuf field")?;
                fields.push(ProtoField { field, wire_type, varint: 0, bytes: &buf[offset..end] });
                offset = end;
            }
            other => return Err(format!("unsupported protobuf wire type {other}")),
        }
    }
    Ok(fields)
}

// ---------- Emulator message codecs ----------

pub fn encode_image_format(format: u32, width: u32, height: u32) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(encode_field_varint(1, format as u64, false));
    out.extend(encode_field_varint(3, width as u64, false));
    out.extend(encode_field_varint(4, height as u64, false));
    out
}

/// Decodes an `ImageResponse`/`Image` payload: field 4 = raw image bytes, field 5 = seq.
pub fn decode_image_response(buf: &[u8]) -> Result<(Vec<u8>, u64), String> {
    let mut image = Vec::new();
    let mut seq = 0u64;
    for f in parse_proto_fields(buf)? {
        match (f.field, f.wire_type) {
            (4, 2) => image = f.bytes.to_vec(),
            (5, 0) => seq = f.varint,
            _ => {}
        }
    }
    Ok((image, seq))
}

/// Encodes a `TouchEvent`. Each tuple is `(id, x, y, pressure)`.
pub fn encode_touch_event(touches: &[(i32, i32, i32, i32)], display: i32) -> Vec<u8> {
    let mut out = Vec::new();
    for &(id, x, y, pressure) in touches {
        let mut inner = Vec::new();
        inner.extend(encode_field_i32(1, x, false));
        inner.extend(encode_field_i32(2, y, false));
        inner.extend(encode_field_i32(3, id, false));
        inner.extend(encode_field_i32(4, pressure, false));
        out.extend(encode_field_bytes(1, &inner));
    }
    if display != 0 {
        out.extend(encode_field_i32(2, display, false));
    }
    out
}

/// Decodes a `TouchEvent` into `(id, x, y, pressure)` rows.
pub fn decode_touch_event(buf: &[u8]) -> Result<Vec<(i32, i32, i32, i32)>, String> {
    let mut out = Vec::new();
    for f in parse_proto_fields(buf)? {
        if f.field != 1 || f.wire_type != 2 {
            continue;
        }
        let mut x = 0i32;
        let mut y = 0i32;
        let mut id = 0i32;
        let mut pressure = 0i32;
        for sf in parse_proto_fields(f.bytes)? {
            if sf.wire_type != 0 {
                continue;
            }
            let v = sf.varint as u32 as i32;
            match sf.field {
                1 => x = v,
                2 => y = v,
                3 => id = v,
                4 => pressure = v,
                _ => {}
            }
        }
        out.push((id, x, y, pressure));
    }
    Ok(out)
}

fn key_alias(lower: &str) -> Option<&'static str> {
    Some(match lower {
        "back" | "goback" => "GoBack",
        "home" | "gohome" => "GoHome",
        "appswitch" | "recents" | "overview" => "AppSwitch",
        "enter" | "return" => "Enter",
        "backspace" | "delete" => "Backspace",
        "power" => "Power",
        "volumeup" => "AudioVolumeUp",
        "volumedown" => "AudioVolumeDown",
        "mute" => "AudioVolumeMute",
        "tab" => "Tab",
        "escape" | "esc" => "Escape",
        "space" => " ",
        "up" => "ArrowUp",
        "down" => "ArrowDown",
        "left" => "ArrowLeft",
        "right" => "ArrowRight",
        _ => return None,
    })
}

pub fn map_key_name(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Some(mapped) = key_alias(&trimmed.to_ascii_lowercase()) {
        return mapped.to_string();
    }
    trimmed.to_string()
}

fn is_named_emulator_key(lower: &str) -> bool {
    matches!(
        lower,
        "goback"
            | "gohome"
            | "appswitch"
            | "enter"
            | "backspace"
            | "power"
            | "audiovolumeup"
            | "audiovolumedown"
            | "audiovolumemute"
            | "tab"
            | "escape"
            | "arrowup"
            | "arrowdown"
            | "arrowleft"
            | "arrowright"
            | "paste"
            | "copy"
            | "cut"
            | "selectall"
            | "insert"
            | "forwarddel"
            | "pagedown"
            | "pageup"
    )
}

/// Encodes a `KeyboardEvent` matching `encodeKeyboardEvent` in `src/grpc_client.mjs`.
pub fn encode_keyboard_event(event_type: i32, key: &str, text: &str) -> Vec<u8> {
    let mut out = encode_field_varint(2, (event_type as i64) as u64, false);
    if !text.is_empty() {
        out.extend(encode_field_string(5, text));
    } else {
        out.extend(encode_field_string(4, &map_key_name(key)));
    }
    out
}

/// Sends named keys via field 4 and free-form text via field 5.
pub fn encode_keyboard_key_or_text(event_type: i32, input: &str) -> Vec<u8> {
    let trimmed = input.trim();
    let lower = trimmed.to_ascii_lowercase();
    if let Some(mapped) = key_alias(&lower) {
        return encode_keyboard_event(event_type, mapped, "");
    }
    if is_named_emulator_key(&lower) {
        return encode_keyboard_event(event_type, trimmed, "");
    }
    if trimmed.is_ascii() && trimmed.chars().count() == 1 {
        return encode_keyboard_event(event_type, trimmed, "");
    }
    encode_keyboard_event(event_type, "", input)
}

/// Decodes a `KeyboardEvent` into `(event_type, key, text)`.
pub fn decode_keyboard_event(buf: &[u8]) -> Result<(i32, String, String), String> {
    let mut event_type = 0i32;
    let mut key = String::new();
    let mut text = String::new();
    for f in parse_proto_fields(buf)? {
        match (f.field, f.wire_type) {
            (2, 0) => event_type = f.varint as u32 as i32,
            (4, 2) => key = String::from_utf8_lossy(f.bytes).into_owned(),
            (5, 2) => text = String::from_utf8_lossy(f.bytes).into_owned(),
            _ => {}
        }
    }
    Ok((event_type, key, text))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotPackage {
    pub snapshot_id: String,
    pub success: bool,
    pub err: String,
}

pub fn decode_snapshot_package(buf: &[u8]) -> Result<SnapshotPackage, String> {
    let mut pkg = SnapshotPackage { snapshot_id: String::new(), success: false, err: String::new() };
    for f in parse_proto_fields(buf)? {
        match (f.field, f.wire_type) {
            (1, 2) => pkg.snapshot_id = String::from_utf8_lossy(f.bytes).into_owned(),
            (3, 0) => pkg.success = f.varint != 0,
            (4, 2) => pkg.err = String::from_utf8_lossy(f.bytes).into_owned(),
            _ => {}
        }
    }
    Ok(pkg)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotInfo {
    pub id: String,
    pub status: String,
    pub status_code: u64,
    pub size_bytes: u64,
}

pub fn decode_snapshot_list(buf: &[u8]) -> Result<Vec<SnapshotInfo>, String> {
    let mut out = Vec::new();
    for f in parse_proto_fields(buf)? {
        if f.field != 1 || f.wire_type != 2 {
            continue;
        }
        let mut id = String::new();
        let mut status = 0u64;
        let mut size = 0u64;
        for sf in parse_proto_fields(f.bytes)? {
            match (sf.field, sf.wire_type) {
                (1, 2) => id = String::from_utf8_lossy(sf.bytes).into_owned(),
                (3, 0) => status = sf.varint,
                (4, 0) => size = sf.varint,
                _ => {}
            }
        }
        if !id.is_empty() {
            let status_name = match status {
                2 => "loaded",
                1 => "incompatible",
                _ => "compatible",
            };
            out.push(SnapshotInfo { id, status: status_name.to_string(), status_code: status, size_bytes: size });
        }
    }
    Ok(out)
}

fn encode_gps_state(lat: f64, lon: f64, speed: f64, bearing: f64, altitude: f64, satellites: u32, passive_update: bool) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(encode_field_bool(1, passive_update, false));
    out.extend(encode_field_double(2, lat, true));
    out.extend(encode_field_double(3, lon, true));
    out.extend(encode_field_double(4, speed, false));
    out.extend(encode_field_double(5, bearing, false));
    out.extend(encode_field_double(6, altitude, false));
    out.extend(encode_field_varint(7, satellites as u64, false));
    out
}

pub fn vm_state_name(code: u64) -> &'static str {
    match code {
        1 => "RUNNING",
        2 => "RESTORE_VM",
        3 => "PAUSED",
        4 => "SAVE_VM",
        5 => "SHUTDOWN",
        7 => "TERMINATE",
        9 => "RESET",
        10 => "INTERNAL_ERROR",
        11 => "RESTART",
        12 => "START",
        13 => "STOP",
        _ => "UNKNOWN",
    }
}

// ---------- gRPC 5-byte framing ----------

pub fn frame_grpc_message(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(0);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

#[derive(Default)]
pub struct GrpcFrameDecoder {
    buf: Vec<u8>,
}

impl GrpcFrameDecoder {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<Vec<u8>>, String> {
        self.buf.extend_from_slice(chunk);
        let mut messages = Vec::new();
        let mut consumed = 0usize;
        loop {
            let avail = self.buf.len() - consumed;
            if avail < 5 {
                break;
            }
            if self.buf[consumed] != 0 {
                return Err(format!("unsupported compressed gRPC frame ({})", self.buf[consumed]));
            }
            let len = u32::from_be_bytes([
                self.buf[consumed + 1],
                self.buf[consumed + 2],
                self.buf[consumed + 3],
                self.buf[consumed + 4],
            ]) as usize;
            let Some(total) = 5usize.checked_add(len) else {
                return Err("gRPC frame length overflow".into());
            };
            if avail < total {
                break;
            }
            let start = consumed + 5;
            messages.push(self.buf[start..start + len].to_vec());
            consumed = start + len;
        }
        if consumed > 0 {
            self.buf.drain(..consumed);
        }
        Ok(messages)
    }
}

fn percent_decode(s: &str) -> String {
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
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn read_grpc_meta(headers: &HeaderMap, grpc_status: &mut Option<i32>, grpc_msg: &mut String) {
    if let Some(v) = headers.get("grpc-status").and_then(|v| v.to_str().ok()) {
        if let Ok(n) = v.trim().parse::<i32>() {
            *grpc_status = Some(n);
        }
    }
    if let Some(v) = headers.get("grpc-message").and_then(|v| v.to_str().ok()) {
        *grpc_msg = percent_decode(v);
    }
}

// ---------- Emulator gRPC client ----------

struct GrpcSession {
    sender: h2::client::SendRequest<Bytes>,
    alive: Arc<AtomicBool>,
    task: tokio::task::JoinHandle<()>,
}

pub struct EmulatorGrpcClient {
    grpc_url: String,
    host: String,
    port: u16,
    authority: String,
    width: u32,
    height: u32,
    touch_width: u32,
    touch_height: u32,
    token: String,
    session: Mutex<Option<GrpcSession>>,
}

impl EmulatorGrpcClient {
    pub fn new(grpc_url: impl Into<String>) -> Self {
        let grpc_url = grpc_url.into();
        let (host, port) = match crate::http_client::parse_http_url(&grpc_url) {
            Ok((h, p, _)) => (h, p),
            Err(_) => (String::new(), 0),
        };
        let authority = if port == 80 { host.clone() } else { format!("{host}:{port}") };
        let width = env_u32(&["MOBILE_SANDBOX_WIDTH", "PA_PHONE_WIDTH"]).unwrap_or(540);
        let height = env_u32(&["MOBILE_SANDBOX_HEIGHT", "PA_PHONE_HEIGHT"]).unwrap_or(960);
        let token = env_pick(&["MOBILE_SANDBOX_GRPC_TOKEN", "PA_PHONE_GRPC_TOKEN"]);
        Self {
            grpc_url,
            host,
            port,
            authority,
            width,
            height,
            touch_width: width,
            touch_height: height,
            token,
            session: Mutex::new(None),
        }
    }

    pub fn from_env() -> Self {
        let url = env_pick(&["MOBILE_SANDBOX_GRPC_URL", "PA_PHONE_GRPC_URL"]);
        let url = if url.is_empty() { "http://127.0.0.1:8554".to_string() } else { url };
        Self::new(url)
    }

    pub fn with_dimensions(mut self, width: u32, height: u32) -> Self {
        self.width = width;
        self.height = height;
        self.touch_width = width;
        self.touch_height = height;
        self
    }

    pub fn with_touch_dimensions(mut self, width: u32, height: u32) -> Self {
        self.touch_width = width;
        self.touch_height = height;
        self
    }

    pub fn with_token(mut self, token: impl Into<String>) -> Self {
        self.token = token.into();
        self
    }

    async fn reset_session(&self) {
        let mut guard = self.session.lock().await;
        if let Some(s) = guard.take() {
            s.alive.store(false, Ordering::Relaxed);
            s.task.abort();
        }
    }

    pub async fn close(&self) {
        self.reset_session().await;
    }

    async fn connect(&self) -> Result<GrpcSession, String> {
        if self.host.is_empty() || self.port == 0 {
            return Err(format!("invalid gRPC url: {}", self.grpc_url));
        }
        let stream = TcpStream::connect((self.host.as_str(), self.port))
            .await
            .map_err(|e| format!("gRPC connect {}:{}: {e}", self.host, self.port))?;
        let _ = stream.set_nodelay(true);
        let mut builder = h2::client::Builder::new();
        builder.initial_window_size(1_000_000);
        builder.initial_connection_window_size(1_000_000);
        builder.max_frame_size(1_000_000);
        let (sender, conn) = builder
            .handshake::<_, Bytes>(stream)
            .await
            .map_err(|e| format!("HTTP2 handshake: {e}"))?;
        let alive = Arc::new(AtomicBool::new(true));
        let alive_clone = alive.clone();
        let task = tokio::spawn(async move {
            let _ = conn.await;
            alive_clone.store(false, Ordering::Relaxed);
        });
        Ok(GrpcSession { sender, alive, task })
    }

    async fn get_sender(&self) -> Result<h2::client::SendRequest<Bytes>, String> {
        let mut guard = self.session.lock().await;
        let need_new = match guard.as_ref() {
            Some(s) => !s.alive.load(Ordering::Relaxed),
            None => true,
        };
        if need_new {
            *guard = Some(self.connect().await?);
        }
        Ok(guard.as_ref().unwrap().sender.clone())
    }

    async fn unary(&self, method_path: &str, payload: &[u8], timeout_ms: u64, retryable: bool) -> Result<Vec<u8>, String> {
        match self.unary_once(method_path, payload, timeout_ms).await {
            Ok(v) => Ok(v),
            Err(err) => {
                self.reset_session().await;
                let transient = is_transient_grpc_error(&err);
                if !retryable || !transient {
                    return Err(err);
                }
                self.unary_once(method_path, payload, timeout_ms).await
            }
        }
    }

    async fn unary_once(&self, method_path: &str, payload: &[u8], timeout_ms: u64) -> Result<Vec<u8>, String> {
        let dur = Duration::from_millis(timeout_ms.max(200));
        tokio::time::timeout(dur, self.unary_inner(method_path, payload))
            .await
            .map_err(|_| format!("gRPC timeout: {method_path}"))?
    }

    async fn unary_inner(&self, method_path: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
        let sender = self.get_sender().await?;
        let mut sender = sender.ready().await.map_err(|e| format!("HTTP2 ready: {e}"))?;
        let uri = format!("http://{}{}", self.authority, method_path);
        let mut builder = Request::builder()
            .method(Method::POST)
            .uri(&uri)
            .header("content-type", "application/grpc")
            .header("te", "trailers");
        if !self.token.is_empty() {
            builder = builder.header("authorization", format!("Bearer {}", self.token));
        }
        let request = builder.body(()).map_err(|e| format!("build gRPC request: {e}"))?;
        let (response_fut, mut send_stream) = sender
            .send_request(request, false)
            .map_err(|e| format!("HTTP2 send_request: {e}"))?;
        send_stream
            .send_data(Bytes::from(frame_grpc_message(payload)), true)
            .map_err(|e| format!("HTTP2 send_data: {e}"))?;

        let response = response_fut.await.map_err(|e| format!("HTTP2 response: {e}"))?;
        let http_status = response.status();
        let mut grpc_status: Option<i32> = None;
        let mut grpc_msg = String::new();
        read_grpc_meta(response.headers(), &mut grpc_status, &mut grpc_msg);

        let mut body = response.into_body();
        let mut decoder = GrpcFrameDecoder::new();
        let mut messages: Vec<Vec<u8>> = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.map_err(|e| format!("HTTP2 body: {e}"))?;
            let _ = body.flow_control().release_capacity(chunk.len());
            messages.extend(decoder.push(&chunk)?);
        }
        if let Some(trailers) = body.trailers().await.map_err(|e| format!("HTTP2 trailers: {e}"))? {
            read_grpc_meta(&trailers, &mut grpc_status, &mut grpc_msg);
        }
        if http_status != http::StatusCode::OK {
            return Err(format!("gRPC HTTP status {}", http_status.as_u16()));
        }
        if let Some(code) = grpc_status {
            if code != 0 {
                return Err(if grpc_msg.is_empty() {
                    format!("gRPC status {code}")
                } else {
                    format!("gRPC status {code}: {grpc_msg}")
                });
            }
        }
        Ok(messages.into_iter().next().unwrap_or_default())
    }

    pub async fn get_screenshot(&self, format: &str) -> Result<(u32, u32, Vec<u8>), String> {
        let format_code = parse_image_format(format)?;
        let payload = encode_image_format(format_code, self.width, self.height);
        let resp = self.unary(&format!("{EC}/getScreenshot"), &payload, 8000, true).await?;
        let (image, _seq) = decode_image_response(&resp)?;
        if image.is_empty() {
            return Err("empty screenshot frame from emulator".into());
        }
        if format_code == 0 {
            if let Some((w, h)) = png_dimensions(&image) {
                return Ok((w, h, image));
            }
        }
        Ok((self.width, self.height, image))
    }

    pub async fn send_touch(&self, touches: &[(i32, i32, i32, i32)]) -> Result<(), String> {
        let tw = self.touch_width.max(1) as i32;
        let th = self.touch_height.max(1) as i32;
        let sx = if self.width > 0 { tw as f64 / self.width as f64 } else { 1.0 };
        let sy = if self.height > 0 { th as f64 / self.height as f64 } else { 1.0 };
        let clamped: Vec<(i32, i32, i32, i32)> = touches
            .iter()
            .map(|&(id, x, y, pressure)| {
                let cx = clamp_coord(x as f64 * sx, tw);
                let cy = clamp_coord(y as f64 * sy, th);
                (id.clamp(0, 9), cx, cy, pressure.clamp(0, 1024))
            })
            .collect();
        let payload = encode_touch_event(&clamped, 0);
        self.unary(&format!("{EC}/sendTouch"), &payload, 5000, false).await.map(|_| ())
    }

    pub async fn send_key(&self, key: &str, event_type: i32) -> Result<(), String> {
        let payload = encode_keyboard_key_or_text(event_type, key);
        self.unary(&format!("{EC}/sendKey"), &payload, 5000, false).await.map(|_| ())
    }

    pub async fn send_text(&self, text: &str) -> Result<(), String> {
        let payload = encode_keyboard_event(2, "", text);
        self.unary(&format!("{EC}/sendKey"), &payload, 5000, false).await.map(|_| ())
    }

    pub async fn get_vm_state(&self) -> Result<String, String> {
        let resp = self.unary(&format!("{EC}/getVmState"), &[], 4000, true).await?;
        let fields = parse_proto_fields(&resp)?;
        let code = fields
            .iter()
            .find(|f| f.field == 1 && f.wire_type == 0)
            .map(|f| f.varint)
            .unwrap_or(0);
        Ok(vm_state_name(code).to_string())
    }

    pub async fn set_vm_state(&self, state: i32) -> Result<(), String> {
        let payload = encode_field_i32(1, state, true);
        self.unary(&format!("{EC}/setVmState"), &payload, 6000, false).await.map(|_| ())
    }

    pub async fn get_clipboard(&self) -> Result<String, String> {
        let resp = self.unary(&format!("{EC}/getClipboard"), &[], 5000, true).await?;
        let fields = parse_proto_fields(&resp)?;
        Ok(fields
            .iter()
            .find(|f| f.field == 1 && f.wire_type == 2)
            .map(|f| String::from_utf8_lossy(f.bytes).into_owned())
            .unwrap_or_default())
    }

    pub async fn set_clipboard(&self, text: &str) -> Result<(), String> {
        let payload = encode_field_string(1, text);
        self.unary(&format!("{EC}/setClipboard"), &payload, 5000, false).await.map(|_| ())
    }

    pub async fn set_gps(&self, lat: f64, lon: f64) -> Result<(), String> {
        if !lat.is_finite() || !(-90.0..=90.0).contains(&lat) || !lon.is_finite() || !(-180.0..=180.0).contains(&lon) {
            return Err("invalid GPS coordinates".into());
        }
        let payload = encode_gps_state(lat, lon, 0.0, 0.0, 0.0, 4, true);
        self.unary(&format!("{EC}/setGps"), &payload, 4000, true).await.map(|_| ())
    }

    pub async fn list_snapshots(&self) -> Result<Vec<String>, String> {
        let payload = encode_field_varint(1, 0, false);
        let resp = self.unary(&format!("{SS}/ListSnapshots"), &payload, 8000, true).await?;
        Ok(decode_snapshot_list(&resp)?.into_iter().map(|s| s.id).collect())
    }

    pub async fn save_snapshot(&self, name: &str) -> Result<(), String> {
        let payload = encode_field_string(1, name);
        let resp = self.unary(&format!("{SS}/SaveSnapshot"), &payload, 25000, false).await?;
        check_snapshot_package(&decode_snapshot_package(&resp)?)
    }

    pub async fn load_snapshot(&self, name: &str) -> Result<(), String> {
        let payload = encode_field_string(1, name);
        let resp = self.unary(&format!("{SS}/LoadSnapshot"), &payload, 25000, false).await?;
        check_snapshot_package(&decode_snapshot_package(&resp)?)
    }

    pub async fn delete_snapshot(&self, name: &str) -> Result<(), String> {
        let payload = encode_field_string(1, name);
        let resp = self.unary(&format!("{SS}/DeleteSnapshot"), &payload, 15000, false).await?;
        check_snapshot_package(&decode_snapshot_package(&resp)?)
    }
}

fn check_snapshot_package(pkg: &SnapshotPackage) -> Result<(), String> {
    if pkg.success {
        return Ok(());
    }
    if !pkg.err.is_empty() {
        return Err(pkg.err.clone());
    }
    Err("snapshot operation failed".into())
}

fn is_transient_grpc_error(err: &str) -> bool {
    if err.starts_with("gRPC status") || err.starts_with("gRPC timeout") {
        return false;
    }
    let lower = err.to_ascii_lowercase();
    ["http2", "econnreset", "epipe", "goaway", "connection", "connect", "closed", "reset"]
        .iter()
        .any(|needle| lower.contains(needle))
}

fn env_pick(keys: &[&str]) -> String {
    for k in keys {
        if let Ok(v) = std::env::var(k) {
            if !v.trim().is_empty() {
                return v.trim().to_string();
            }
        }
    }
    String::new()
}

fn env_u32(keys: &[&str]) -> Option<u32> {
    let s = env_pick(keys);
    s.parse::<u32>().ok()
}

fn parse_image_format(format: &str) -> Result<u32, String> {
    let trimmed = format.trim();
    if trimmed.is_empty() {
        return Ok(0);
    }
    if let Ok(n) = trimmed.parse::<u32>() {
        return Ok(n);
    }
    match trimmed.to_ascii_uppercase().as_str() {
        "PNG" => Ok(0),
        "RGB888" => Ok(1),
        "RGBA8888" => Ok(2),
        other => Err(format!("unsupported image format: {other}")),
    }
}

fn png_dimensions(data: &[u8]) -> Option<(u32, u32)> {
    const SIG: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
    if data.len() < 24 || data[..8] != SIG {
        return None;
    }
    let w = u32::from_be_bytes([data[16], data[17], data[18], data[19]]);
    let h = u32::from_be_bytes([data[20], data[21], data[22], data[23]]);
    if w == 0 || h == 0 {
        None
    } else {
        Some((w, h))
    }
}

fn clamp_coord(v: f64, max: i32) -> i32 {
    if !v.is_finite() {
        return 0;
    }
    let r = v.round().max(0.0).min(max as f64);
    r as i32
}

// ---------- Persistent ADB shell ----------

struct ShellState {
    child: Option<Child>,
    stdin: Option<ChildStdin>,
    stdout: Option<BufReader<ChildStdout>>,
    buf: Vec<u8>,
}

impl ShellState {
    fn reset(&mut self) {
        self.stdin.take();
        self.stdout.take();
        self.buf.clear();
        if let Some(mut child) = self.child.take() {
            let _ = child.start_kill();
            tokio::spawn(async move {
                let _ = child.wait().await;
            });
        }
    }
}

#[derive(Debug)]
enum ShellExecError {
    Eof(String),
    Other(String),
}

struct UiDaemonProc {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl UiDaemonProc {
    async fn kill(&mut self) {
        let _ = self.child.start_kill();
        let _ = self.child.wait().await;
    }
}

pub struct PersistentAdbShell {
    adb_bin: String,
    serial: String,
    default_timeout_ms: u64,
    state: Mutex<ShellState>,
    daemon: Mutex<Option<UiDaemonProc>>,
    daemon_jar_checked: AtomicU8,
    _counter: AtomicU64,
}

impl PersistentAdbShell {
    pub fn new(adb_bin: impl Into<String>, serial: impl Into<String>) -> Self {
        Self {
            adb_bin: adb_bin.into(),
            serial: serial.into(),
            default_timeout_ms: 6000,
            state: Mutex::new(ShellState { child: None, stdin: None, stdout: None, buf: Vec::new() }),
            daemon: Mutex::new(None),
            daemon_jar_checked: AtomicU8::new(0),
            _counter: AtomicU64::new(0),
        }
    }

    pub fn with_default_timeout(mut self, timeout_ms: u64) -> Self {
        self.default_timeout_ms = timeout_ms.max(200);
        self
    }

    pub fn serial(&self) -> &str {
        &self.serial
    }

    pub fn adb_bin(&self) -> &str {
        &self.adb_bin
    }

    async fn ensure_shell(&self, state: &mut ShellState) -> Result<(), String> {
        if state.child.is_some() && state.stdin.is_some() && state.stdout.is_some() {
            let alive = matches!(state.child.as_mut().unwrap().try_wait(), Ok(None));
            if alive {
                return Ok(());
            }
        }
        state.reset();
        let mut cmd = Command::new(&self.adb_bin);
        let serial = self.serial.trim();
        if !serial.is_empty() {
            cmd.arg("-s").arg(serial);
        }
        cmd.arg("shell").arg("-T");
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let mut child = cmd.spawn().map_err(|e| format!("spawn adb shell: {e}"))?;
        let stdin = child.stdin.take().ok_or_else(|| "adb shell stdin unavailable".to_string())?;
        let stdout = child.stdout.take().ok_or_else(|| "adb shell stdout unavailable".to_string())?;
        state.child = Some(child);
        state.stdin = Some(stdin);
        state.stdout = Some(BufReader::new(stdout));
        state.buf.clear();
        Ok(())
    }

    /// Executes a shell command over a persistent `adb shell -T` using sentinel framing.
    /// Returns `(exit_code, stdout)`.
    pub async fn exec(&self, shell_cmd: &str, timeout_ms: u64) -> Result<(i32, String), String> {
        if shell_cmd.trim().is_empty() {
            return Err("shellCmd must be non-empty".into());
        }
        let budget = if timeout_ms == 0 { self.default_timeout_ms } else { timeout_ms }.max(200);
        let mut state = self.state.lock().await;
        for attempt in 0..2 {
            self.ensure_shell(&mut state).await?;
            match self.exec_locked(&mut state, shell_cmd, budget).await {
                Ok(v) => return Ok(v),
                Err(ShellExecError::Eof(msg)) if attempt == 0 => {
                    let _ = msg;
                    state.reset();
                    continue;
                }
                Err(ShellExecError::Eof(msg)) | Err(ShellExecError::Other(msg)) => return Err(msg),
            }
        }
        Err("persistent adb shell failed".into())
    }

    pub async fn exec_default(&self, shell_cmd: &str) -> Result<(i32, String), String> {
        self.exec(shell_cmd, self.default_timeout_ms).await
    }

    async fn exec_locked(&self, state: &mut ShellState, shell_cmd: &str, timeout_ms: u64) -> Result<(i32, String), ShellExecError> {
        let id = uuid::Uuid::new_v4().simple().to_string();
        let marker = format!("__MS_END_{}__:", &id[..16]);
        // Run inside a subshell `( ... )` so commands invoking `exit`, `cd`, `set -e`, or
        // shell variables never terminate or pollute the persistent `adb shell -T` session.
        let script = format!("( {shell_cmd}\n); __ms_rc=$?; printf '\\n{marker}%s\\n' \"$__ms_rc\"\n");
        {
            let stdin = state
                .stdin
                .as_mut()
                .ok_or_else(|| ShellExecError::Other("persistent adb shell stdin closed".into()))?;
            if let Err(e) = stdin.write_all(script.as_bytes()).await {
                state.reset();
                return Err(ShellExecError::Other(format!("persistent adb shell write: {e}")));
            }
            if let Err(e) = stdin.flush().await {
                state.reset();
                return Err(ShellExecError::Other(format!("persistent adb shell flush: {e}")));
            }
        }

        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        let marker_bytes = marker.as_bytes();
        let mut search_from = 0usize;
        loop {
            if let Some(pos) = find_subslice(&state.buf[search_from..], marker_bytes).map(|r| search_from + r) {
                let after_marker = pos + marker_bytes.len();
                if let Some(rel_nl) = state.buf[after_marker..].iter().position(|&b| b == b'\n') {
                    let line_end = after_marker + rel_nl;
                    let meta = String::from_utf8_lossy(&state.buf[after_marker..line_end]).trim().to_string();
                    let raw_stdout = state.buf[..pos].to_vec();
                    state.buf.drain(..=line_end);
                    let mut stdout = String::from_utf8_lossy(&raw_stdout).replace("\r\n", "\n");
                    if stdout.ends_with('\n') {
                        stdout.pop();
                    }
                    let exit_code = meta.parse::<i32>().unwrap_or(0);
                    return Ok((exit_code, stdout));
                }
            } else {
                search_from = state.buf.len().saturating_sub(marker_bytes.len().saturating_sub(1));
            }
            if state.buf.len() > MAX_OUTPUT_BYTES {
                state.reset();
                return Err(ShellExecError::Other(format!(
                    "persistent adb shell output exceeded {MAX_OUTPUT_BYTES} bytes"
                )));
            }
            let now = Instant::now();
            if now >= deadline {
                let msg = format!("persistent adb shell timed out after {timeout_ms}ms");
                state.reset();
                return Err(ShellExecError::Other(msg));
            }
            let remaining = deadline - now;
            let mut tmp = [0u8; 8192];
            let read_res = if state.stdout.is_some() {
                let reader = state.stdout.as_mut().unwrap();
                tokio::time::timeout(remaining, reader.read(&mut tmp)).await
            } else {
                state.reset();
                return Err(ShellExecError::Eof("persistent adb shell stdout closed".into()));
            };
            match read_res {
                Err(_) => {
                    let msg = format!("persistent adb shell timed out after {timeout_ms}ms");
                    state.reset();
                    return Err(ShellExecError::Other(msg));
                }
                Ok(Ok(0)) => {
                    state.reset();
                    return Err(ShellExecError::Eof("persistent adb shell exited unexpectedly".into()));
                }
                Ok(Ok(n)) => state.buf.extend_from_slice(&tmp[..n]),
                Ok(Err(e)) => {
                    state.reset();
                    return Err(ShellExecError::Other(format!("persistent adb shell read: {e}")));
                }
            }
        }
    }

    pub async fn stop(&self) {
        {
            let mut state = self.state.lock().await;
            state.reset();
        }
        self.stop_daemon().await;
    }

    /// Non-blockingly reaps any exited persistent `adb shell` or `MsUiDaemon` child so
    /// an ADB server restart or emulator disconnect never leaves `<defunct>` zombies.
    pub fn reap_exited(&self) -> usize {
        let mut reaped = 0;
        if let Ok(mut state) = self.state.try_lock() {
            let exited = match state.child.as_mut() {
                Some(child) => !matches!(child.try_wait(), Ok(None)),
                None => false,
            };
            if exited {
                state.stdin.take();
                state.stdout.take();
                state.buf.clear();
                state.child.take();
                reaped += 1;
            }
        }
        if let Ok(mut guard) = self.daemon.try_lock() {
            let exited = match guard.as_mut() {
                Some(proc) => !matches!(proc.child.try_wait(), Ok(None)),
                None => false,
            };
            if exited {
                guard.take();
                reaped += 1;
            }
        }
        reaped
    }

    async fn stop_daemon(&self) {
        let mut guard = self.daemon.lock().await;
        if let Some(mut proc) = guard.take() {
            proc.kill().await;
        }
    }

const EMBEDDED_UI_DAEMON_JAR: &[u8] = include_bytes!("../../android/ms-ui-daemon.jar");

    async fn daemon_jar_present(&self) -> bool {
        let cached = self.daemon_jar_checked.load(Ordering::Relaxed);
        if cached == 1 {
            return true;
        }
        let exists = adb_exec(&self.adb_bin, &self.serial, &["shell", "test", "-s", UI_DAEMON_JAR], 2500)
            .await
            .is_ok();
        if exists {
            self.daemon_jar_checked.store(1, Ordering::Relaxed);
            return true;
        }
        // Auto-push the embedded 5 KB ms-ui-daemon.jar so every Android slot gets ~20ms UI trees out of the box.
        let tmp_jar = std::env::temp_dir().join(format!("ms-ui-daemon-{}.jar", std::process::id()));
        if tokio::fs::write(&tmp_jar, Self::EMBEDDED_UI_DAEMON_JAR).await.is_ok() {
            let tmp_str = tmp_jar.to_string_lossy().into_owned();
            let pushed = adb_exec(&self.adb_bin, &self.serial, &["push", &tmp_str, UI_DAEMON_JAR], 6000)
                .await
                .is_ok();
            let _ = tokio::fs::remove_file(&tmp_jar).await;
            if pushed {
                self.daemon_jar_checked.store(1, Ordering::Relaxed);
                return true;
            }
        }
        false
    }

    async fn spawn_daemon(&self) -> Result<UiDaemonProc, String> {
        let mut cmd = Command::new(&self.adb_bin);
        let serial = self.serial.trim();
        if !serial.is_empty() {
            cmd.arg("-s").arg(serial);
        }
        cmd.arg("shell").arg("-T").arg(UI_DAEMON_CMD);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let mut child = cmd.spawn().map_err(|e| format!("spawn ui hierarchy daemon: {e}"))?;
        let stdin = child.stdin.take().ok_or_else(|| "ui hierarchy daemon stdin unavailable".to_string())?;
        let stdout = child.stdout.take().ok_or_else(|| "ui hierarchy daemon stdout unavailable".to_string())?;
        let mut reader = BufReader::new(stdout);
        let ready = match read_timeout_line(&mut reader, Duration::from_millis(4000)).await {
            Ok(line) => line,
            Err(e) => {
                let _ = child.start_kill();
                let _ = child.wait().await;
                return Err(e);
            }
        };
        if ready != "READY" {
            let _ = child.start_kill();
            let _ = child.wait().await;
            return Err(format!("ui hierarchy daemon unexpected handshake: {}", truncate_chars(&ready, 120)));
        }
        Ok(UiDaemonProc { child, stdin, stdout: reader })
    }

    async fn dump_via_daemon(&self, timeout_ms: u64) -> Result<String, String> {
        if !self.daemon_jar_present().await {
            return Err("ui hierarchy daemon jar not found".into());
        }
        let mut guard = self.daemon.lock().await;
        if guard.is_none() {
            *guard = Some(self.spawn_daemon().await?);
        }
        let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(200));
        let res = {
            let proc = guard.as_mut().unwrap();
            daemon_dump_once(proc, deadline).await
        };
        if res.is_err() {
            if let Some(mut proc) = guard.take() {
                proc.kill().await;
            }
        }
        res
    }

    /// Dumps the current UI hierarchy: persistent `MsUiDaemon` first, then bounded
    /// `uiautomator dump` fallbacks. Returns `(elements, xml, transport)`.
    pub async fn dump_ui_hierarchy_with_transport(
        &self,
        max_elements: usize,
    ) -> Result<(Vec<UiElement>, String, &'static str), String> {
        let mut daemon_err = String::new();
        if fast_hierarchy_enabled() && !self.serial.trim().is_empty() {
            match self.dump_via_daemon(2500).await {
                Ok(xml) if xml.contains("<hierarchy") || xml.contains("<?xml") => {
                    return Ok((parse_android_ui_xml(&xml, max_elements), xml, "ms-ui-daemon"));
                }
                Ok(_) => {
                    daemon_err = "ui hierarchy daemon returned non-xml payload".into();
                    self.stop_daemon().await;
                }
                Err(e) => daemon_err = e,
            }
        }
        match self.dump_uiautomator_fallback().await {
            Ok(xml) if !xml.is_empty() => {
                Ok((parse_android_ui_xml(&xml, max_elements), xml, "uiautomator-fallback"))
            }
            Ok(_) => Err(join_dump_errors(&daemon_err, "uiautomator dump returned empty xml")),
            Err(e) => Err(join_dump_errors(&daemon_err, &e)),
        }
    }

    /// Dumps the current UI hierarchy: persistent `MsUiDaemon` first, then bounded
    /// `uiautomator dump` fallbacks. Returns `(elements, xml)`.
    pub async fn dump_ui_hierarchy(&self, max_elements: usize) -> Result<(Vec<UiElement>, String), String> {
        let (elements, xml, _) = self.dump_ui_hierarchy_with_transport(max_elements).await?;
        Ok((elements, xml))
    }

    async fn dump_uiautomator_fallback(&self) -> Result<String, String> {
        let _ = adb_exec(&self.adb_bin, &self.serial, &["shell", "pkill", "-f", "[M]sUiDaemon"], 2000).await;
        if let Ok(out) = adb_exec(
            &self.adb_bin,
            &self.serial,
            &["exec-out", "sh", "-c", "uiautomator dump --compressed /dev/tty 2>/dev/null"],
            1800,
        )
        .await
        {
            let xml = extract_hierarchy_xml(&out);
            if !xml.is_empty() {
                return Ok(xml);
            }
        }
        if let Ok(out) = adb_exec(
            &self.adb_bin,
            &self.serial,
            &["exec-out", "sh", "-c", "uiautomator dump /dev/tty 2>/dev/null"],
            1800,
        )
        .await
        {
            let xml = extract_hierarchy_xml(&out);
            if !xml.is_empty() {
                return Ok(xml);
            }
        }
        let file_cmd = format!(
            "rm -f {UI_DUMP_REMOTE_FILE}; uiautomator dump --compressed {UI_DUMP_REMOTE_FILE} >/dev/null 2>&1 || uiautomator dump {UI_DUMP_REMOTE_FILE} >/dev/null 2>&1; cat {UI_DUMP_REMOTE_FILE} 2>/dev/null"
        );
        if let Ok(out) = adb_exec(&self.adb_bin, &self.serial, &["exec-out", "sh", "-c", &file_cmd], 12000).await {
            let xml = extract_hierarchy_xml(&out);
            if !xml.is_empty() {
                return Ok(xml);
            }
        }
        let _ = adb_exec(&self.adb_bin, &self.serial, &["shell", "pkill", "-f", "[u]iautomator"], 3000).await;
        let recover_cmd = format!("sleep 2; {file_cmd}");
        if let Ok(out) = adb_exec(&self.adb_bin, &self.serial, &["exec-out", "sh", "-c", &recover_cmd], 25000).await {
            let xml = extract_hierarchy_xml(&out);
            if !xml.is_empty() {
                return Ok(xml);
            }
        }
        Err("uiautomator dump failed".into())
    }
}

fn join_dump_errors(daemon_err: &str, fallback_err: &str) -> String {
    if daemon_err.is_empty() {
        fallback_err.to_string()
    } else {
        format!("{daemon_err}; {fallback_err}")
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn remaining_until(deadline: Instant) -> Result<Duration, String> {
    let now = Instant::now();
    if now >= deadline {
        Err("ui hierarchy daemon timed out".into())
    } else {
        Ok(deadline - now)
    }
}

async fn read_timeout_line(reader: &mut BufReader<ChildStdout>, dur: Duration) -> Result<String, String> {
    let mut line = String::new();
    let n = tokio::time::timeout(dur, reader.read_line(&mut line))
        .await
        .map_err(|_| "ui hierarchy daemon timed out".to_string())?
        .map_err(|e| format!("ui hierarchy daemon read: {e}"))?;
    if n == 0 {
        return Err("ui hierarchy daemon closed".into());
    }
    Ok(line.trim_end_matches(|c| c == '\r' || c == '\n').to_string())
}

async fn read_exact_timeout(reader: &mut BufReader<ChildStdout>, len: usize, dur: Duration) -> Result<Vec<u8>, String> {
    let mut buf = vec![0u8; len];
    tokio::time::timeout(dur, reader.read_exact(&mut buf))
        .await
        .map_err(|_| "ui hierarchy daemon timed out".to_string())?
        .map_err(|e| format!("ui hierarchy daemon read: {e}"))?;
    Ok(buf)
}

async fn daemon_dump_once(proc: &mut UiDaemonProc, deadline: Instant) -> Result<String, String> {
    for attempt in 0..2 {
        proc.stdin
            .write_all(b"DUMP\n")
            .await
            .map_err(|e| format!("ui hierarchy daemon write: {e}"))?;
        proc.stdin
            .flush()
            .await
            .map_err(|e| format!("ui hierarchy daemon flush: {e}"))?;
        let hdr = read_timeout_line(&mut proc.stdout, remaining_until(deadline)?).await?;
        if hdr == "ERR null_root" {
            if attempt == 0 {
                let wait = Duration::from_millis(120);
                if deadline.saturating_duration_since(Instant::now()) > wait + Duration::from_millis(30) {
                    tokio::time::sleep(wait).await;
                    continue;
                }
            }
            return Err("ui hierarchy daemon error: null_root".into());
        }
        if let Some(rest) = hdr.strip_prefix("ERR ") {
            return Err(format!("ui hierarchy daemon error: {}", truncate_chars(rest, 120)));
        }
        let len: usize = hdr
            .strip_prefix("OK ")
            .and_then(|s| s.trim().parse().ok())
            .ok_or_else(|| format!("ui hierarchy daemon malformed header: {}", truncate_chars(&hdr, 120)))?;
        if len == 0 || len > MAX_XML_BYTES {
            return Err(format!("ui hierarchy daemon invalid byte length: {len}"));
        }
        let bytes = read_exact_timeout(&mut proc.stdout, len, remaining_until(deadline)?).await?;
        let tail_dur = remaining_until(deadline)?.min(Duration::from_millis(1000));
        read_timeout_line(&mut proc.stdout, tail_dur).await?;
        return String::from_utf8(bytes).map_err(|_| "ui hierarchy daemon returned non-utf8 payload".to_string());
    }
    Err("ui hierarchy daemon error: null_root".into())
}

fn fast_hierarchy_enabled() -> bool {
    let raw = std::env::var("MOBILE_SANDBOX_FAST_HIERARCHY")
        .ok()
        .or_else(|| std::env::var("PA_PHONE_FAST_HIERARCHY").ok())
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if raw.is_empty() {
        return true;
    }
    !matches!(raw.as_str(), "0" | "false" | "off" | "no")
}

fn extract_hierarchy_xml(stdout: &str) -> String {
    let Some(hier) = stdout.find("<hierarchy") else {
        return String::new();
    };
    let decl = stdout.find("<?xml");
    let start = match decl {
        Some(d) if d < hier => d,
        _ => hier,
    };
    stdout[start..].to_string()
}

/// Waits for a spawned child's stdout/stderr/exit within `dur`. On timeout, explicitly
/// sends SIGKILL and awaits child reaping so timed-out subprocesses never linger as zombies.
pub async fn wait_child_output_timeout(
    mut child: Child,
    dur: Duration,
    timeout_msg: &str,
) -> Result<std::process::Output, String> {
    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();
    let out_fut = async {
        let mut buf = Vec::new();
        if let Some(ref mut r) = stdout {
            let _ = r.read_to_end(&mut buf).await;
        }
        buf
    };
    let err_fut = async {
        let mut buf = Vec::new();
        if let Some(ref mut r) = stderr {
            let _ = r.read_to_end(&mut buf).await;
        }
        buf
    };
    let combined = async {
        let (out_buf, err_buf, status) = tokio::join!(out_fut, err_fut, child.wait());
        status.map(|status| std::process::Output {
            status,
            stdout: out_buf,
            stderr: err_buf,
        })
    };
    match tokio::time::timeout(dur, combined).await {
        Ok(Ok(output)) => Ok(output),
        Ok(Err(e)) => Err(format!("wait: {e}")),
        Err(_) => {
            let _ = child.start_kill();
            let _ = tokio::time::timeout(Duration::from_millis(500), child.wait()).await;
            Err(timeout_msg.to_string())
        }
    }
}

/// One-shot ADB invocation (`push`, `pull`, `devices`, `exec-out`, ...). Returns stdout on exit 0.
pub async fn adb_exec(adb_bin: &str, serial: &str, args: &[&str], timeout_ms: u64) -> Result<String, String> {
    let mut cmd = Command::new(adb_bin);
    let serial = serial.trim();
    if !serial.is_empty() {
        cmd.arg("-s").arg(serial);
    }
    cmd.args(args);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let child = cmd.spawn().map_err(|e| format!("spawn adb: {e}"))?;
    let dur = Duration::from_millis(timeout_ms.max(200));
    let timeout_msg = format!("adb timeout after {timeout_ms}ms");
    let output = wait_child_output_timeout(child, dur, &timeout_msg)
        .await
        .map_err(|e| if e == timeout_msg { e } else { format!("adb {e}") })?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    if !output.status.success() {
        let code = output.status.code().unwrap_or(-1);
        let detail = stderr.trim();
        return Err(if detail.is_empty() {
            format!("adb exited with code {code}")
        } else {
            format!("adb exited with code {code}: {}", truncate_chars(detail, 240))
        });
    }
    Ok(stdout)
}

// ---------- Android UI hierarchy XML parser ----------

fn truncate_chars(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

pub fn decode_xml_entities(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp..];
        if let Some(semi) = after.find(';') {
            let ent = &after[1..semi];
            let decoded: Option<char> = match ent {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                    u32::from_str_radix(&ent[2..], 16).ok().and_then(char::from_u32)
                }
                _ if ent.starts_with('#') => ent[1..].parse::<u32>().ok().and_then(char::from_u32),
                _ => None,
            };
            if let Some(c) = decoded {
                out.push(c);
                rest = &after[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = &after[1..];
    }
    out.push_str(rest);
    out
}

fn find_xml_tag_end(raw: &str, start: usize) -> Option<usize> {
    let bytes = raw.as_bytes();
    let mut quote: u8 = 0;
    let mut i = start;
    while i < bytes.len() {
        let b = bytes[i];
        if quote != 0 {
            if b == quote {
                quote = 0;
            }
        } else if b == b'"' || b == b'\'' {
            quote = b;
        } else if b == b'>' {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn parse_xml_attrs(slice: &str) -> Vec<(String, String)> {
    let bytes = slice.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let key_start = i;
        while i < bytes.len() && bytes[i] != b'=' && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let key = &slice[key_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            break;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || (bytes[i] != b'"' && bytes[i] != b'\'') {
            break;
        }
        let quote = bytes[i];
        i += 1;
        let val_start = i;
        while i < bytes.len() && bytes[i] != quote {
            i += 1;
        }
        let val = &slice[val_start..i];
        if i < bytes.len() {
            i += 1;
        }
        if !key.is_empty() {
            out.push((key.to_string(), decode_xml_entities(val)));
        }
    }
    out
}

fn attr<'a>(attrs: &'a [(String, String)], key: &str) -> &'a str {
    attrs.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str()).unwrap_or("")
}

fn parse_bounds(raw: &str) -> Option<[i32; 4]> {
    let s = raw.trim();
    let rest = s.strip_prefix('[')?;
    let (a, rest) = rest.split_once(',')?;
    let (b, rest) = rest.split_once("][")?;
    let (c, rest) = rest.split_once(',')?;
    let d = rest.strip_suffix(']')?;
    Some([
        a.trim().parse().ok()?,
        b.trim().parse().ok()?,
        c.trim().parse().ok()?,
        d.trim().parse().ok()?,
    ])
}

fn normalize_credential_identifier(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len() + 4);
    for (i, &c) in chars.iter().enumerate() {
        if i > 0 && c.is_ascii_uppercase() && chars[i - 1].is_ascii_lowercase() {
            out.push(' ');
        }
        if matches!(c, '/' | '_' | '.' | ':' | '-') {
            out.push(' ');
        } else {
            out.push(c);
        }
    }
    out
}

fn has_credential_marker(s: &str) -> bool {
    let norm = normalize_credential_identifier(s).to_ascii_lowercase();
    norm.split_whitespace()
        .any(|w| matches!(w, "password" | "passcode" | "pwd" | "pin" | "cvv" | "otp" | "captcha" | "recaptcha"))
        || s.contains("密码")
        || s.contains("验证码")
        || s.contains("滑块验证")
}

fn is_sensitive_editable(res_id: &str, text: &str, desc: &str) -> bool {
    has_credential_marker(res_id) || has_credential_marker(text) || has_credential_marker(desc)
}

struct PendingUiEntry {
    order: usize,
    interactive: bool,
    is_empty_wrapper: bool,
    child_labels: Vec<usize>,
    has_interactive_child: bool,
    dropped: bool,
    element: UiElement,
}

/// Parses Android UIAutomator XML into compact `UiElement`s matching `parseUiHierarchy`.
pub fn parse_android_ui_xml(xml: &str, max_elements: usize) -> Vec<UiElement> {
    if max_elements == 0 || xml.is_empty() {
        return Vec::new();
    }
    let raw = xml;
    let scan_cap = max_elements.saturating_mul(8).max(500);
    let mut entries: Vec<PendingUiEntry> = Vec::new();
    let mut stack: Vec<Option<usize>> = Vec::new();
    let mut pos = 0usize;

    while pos < raw.len() && entries.len() < scan_cap {
        let next_open = raw[pos..].find("<node ").map(|i| pos + i);
        let next_close = raw[pos..].find("</node>").map(|i| pos + i);
        if let Some(close_idx) = next_close {
            if next_open.map_or(true, |open_idx| close_idx < open_idx) {
                if !stack.is_empty() {
                    stack.pop();
                }
                pos = close_idx + 7;
                continue;
            }
        }
        let Some(open_idx) = next_open else {
            break;
        };
        let Some(end) = find_xml_tag_end(raw, open_idx + 6) else {
            break;
        };
        pos = end + 1;
        let self_closing = end > open_idx + 6 && raw.as_bytes()[end - 1] == b'/';
        let slice_start = open_idx + 6;
        let slice_end = if self_closing { end - 1 } else { end };
        let slice = &raw[slice_start..slice_end];
        let attrs = parse_xml_attrs(slice);

        let mut created: Option<usize> = None;
        let bounds_opt = parse_bounds(attr(&attrs, "bounds"));
        if let Some([x1, y1, x2, y2]) = bounds_opt {
            if x2 > x1 && y2 > y1 && x2 > 0 && y2 > 0 {
                let password = attr(&attrs, "password") == "true";
                let raw_text = attr(&attrs, "text").trim().to_string();
                let raw_desc = attr(&attrs, "content-desc").trim().to_string();
                let res_id_full = attr(&attrs, "resource-id").trim().to_string();
                let res_id = res_id_full.split('/').last().unwrap_or("").to_string();
                let class_name = attr(&attrs, "class");
                let clickable = attr(&attrs, "clickable") == "true";
                let editable = class_name == "android.widget.EditText" || attr(&attrs, "editable") == "true";
                let scrollable = attr(&attrs, "scrollable") == "true";
                let checkable = attr(&attrs, "checkable") == "true";
                let checked = attr(&attrs, "checked") == "true";
                let selected = attr(&attrs, "selected") == "true";
                let focused = attr(&attrs, "focused") == "true";
                let long_clickable = attr(&attrs, "long-clickable") == "true";
                let enabled = attr(&attrs, "enabled") != "false";
                let interactive = clickable || editable || scrollable || checkable || long_clickable;
                let mask = password || (editable && is_sensitive_editable(&res_id, &raw_text, &raw_desc));
                let text = if mask { String::new() } else { truncate_chars(raw_text.trim(), 64) };
                let desc = if mask { String::new() } else { truncate_chars(raw_desc.trim(), 64) };

                if !text.is_empty() || !desc.is_empty() || interactive {
                    let role = if editable {
                        "input"
                    } else if scrollable {
                        "scroll"
                    } else if clickable || checkable || long_clickable {
                        "button"
                    } else {
                        "text"
                    };
                    let name = if !text.is_empty() { text.clone() } else { desc.clone() };
                    let value = if !text.is_empty() && !desc.is_empty() && desc != text {
                        Some(desc.clone())
                    } else {
                        None
                    };
                    let id = if res_id.is_empty() { None } else { Some(truncate_chars(&res_id, 48)) };
                    let mut states: Vec<String> = Vec::new();
                    if clickable {
                        states.push("clickable".into());
                    }
                    if scrollable {
                        states.push("scrollable".into());
                    }
                    if checked {
                        states.push("checked".into());
                    }
                    if selected {
                        states.push("selected".into());
                    }
                    if focused {
                        states.push("focused".into());
                    }
                    if !enabled {
                        states.push("disabled".into());
                    }
                    if password {
                        states.push("password".into());
                    } else if mask {
                        states.push("sensitive".into());
                    }
                    let bx1 = x1.max(0);
                    let by1 = y1.max(0);
                    let cx = ((bx1 as f64 + x2 as f64) / 2.0).round() as i32;
                    let cy = ((by1 as f64 + y2 as f64) / 2.0).round() as i32;
                    let entry_idx = entries.len();
                    entries.push(PendingUiEntry {
                        order: entry_idx,
                        interactive,
                        is_empty_wrapper: (clickable || checkable || long_clickable)
                            && !editable
                            && !scrollable
                            && text.is_empty()
                            && desc.is_empty(),
                        child_labels: Vec::new(),
                        has_interactive_child: false,
                        dropped: false,
                        element: UiElement {
                            ref_id: String::new(),
                            role: role.to_string(),
                            name,
                            cx,
                            cy,
                            bounds: Some([bx1, by1, x2, y2]),
                            value,
                            id,
                            states,
                            platform: "android".to_string(),
                        },
                    });
                    for anc_idx in stack.iter().rev().flatten() {
                        let anc = &mut entries[*anc_idx];
                        if interactive {
                            anc.has_interactive_child = true;
                        }
                        if anc.is_empty_wrapper {
                            if !interactive && (!text.is_empty() || !desc.is_empty()) {
                                anc.child_labels.push(entry_idx);
                            }
                            break;
                        }
                    }
                    created = Some(entry_idx);
                }
            }
        }
        if !self_closing {
            stack.push(created);
        }
    }

    for i in 0..entries.len() {
        if entries[i].is_empty_wrapper && !entries[i].has_interactive_child && entries[i].child_labels.len() == 1 {
            let child_idx = entries[i].child_labels[0];
            let (child_name, child_id, child_value, child_states) = {
                let c = &entries[child_idx].element;
                (c.name.clone(), c.id.clone(), c.value.clone(), c.states.clone())
            };
            let parent = &mut entries[i].element;
            if parent.name.is_empty() {
                parent.name = child_name;
            }
            if parent.id.is_none() {
                parent.id = child_id;
            }
            if parent.value.is_none() {
                parent.value = child_value;
            }
            for st in child_states {
                if (st == "password" || st == "sensitive") && !parent.states.iter().any(|s| s == &st) {
                    parent.states.push(st);
                }
            }
            entries[child_idx].dropped = true;
        }
    }

    let active: Vec<&PendingUiEntry> = entries.iter().filter(|e| !e.dropped).collect();
    if active.is_empty() {
        return Vec::new();
    }
    let interactive_count = active.iter().filter(|e| e.interactive).count();
    let mut selected: Vec<&PendingUiEntry> = Vec::with_capacity(max_elements.min(active.len()));
    if interactive_count >= max_elements {
        for e in active.iter().copied().filter(|e| e.interactive) {
            if selected.len() >= max_elements {
                break;
            }
            selected.push(e);
        }
    } else {
        for e in active.iter().copied().filter(|e| e.interactive) {
            selected.push(e);
        }
        let mut remaining = max_elements - interactive_count;
        for e in active.iter().copied().filter(|e| !e.interactive) {
            if remaining == 0 {
                break;
            }
            selected.push(e);
            remaining -= 1;
        }
    }
    selected.sort_by_key(|e| e.order);
    selected
        .into_iter()
        .enumerate()
        .map(|(i, e)| {
            let mut el = e.element.clone();
            el.ref_id = format!("@e{}", i + 1);
            el
        })
        .collect()
}

// ---------- High-level helpers ----------

static REMOTE_PATH_RE: OnceLock<regex::Regex> = OnceLock::new();

/// Validates a remote device path: must stay inside `/sdcard/` or `/data/local/tmp/`
/// and contain only safe path characters (no shell metacharacters or `..` segments).
pub fn validate_remote_path(p: &str) -> Result<&str, ApiError> {
    let re = REMOTE_PATH_RE.get_or_init(|| {
        regex::Regex::new(r"^/(?:sdcard|data/local/tmp)/[a-zA-Z0-9._/@ -]{1,240}$").expect("valid regex")
    });
    let s = p.trim();
    let bad = ApiError::bad_request(
        "invalid_remote_path",
        "remotePath must stay inside /sdcard/ or /data/local/tmp/",
    );
    if s.is_empty() || s.contains('\0') || !re.is_match(s) {
        return Err(bad);
    }
    if s.split('/').any(|seg| seg == "..") {
        return Err(bad);
    }
    Ok(s)
}

fn crash_regexes() -> &'static (regex::Regex, regex::Regex) {
    static RES: OnceLock<(regex::Regex, regex::Regex)> = OnceLock::new();
    RES.get_or_init(|| {
        let crash = regex::Regex::new(
            r"(?i)FATAL EXCEPTION|Fatal signal \d+|Build fingerprint:|\bANR in\b|\bam_crash\b|\bam_anr\b|\bSIGSEGV\b",
        )
        .expect("valid regex");
        let anr = regex::Regex::new(r"(?i)\bANR in\b|\bam_anr\b").expect("valid regex");
        (crash, anr)
    })
}

/// Scans logcat text for crashes and ANRs. Returns `(fatal_count, anr_count, events)`.
pub fn scan_crashes_and_anrs(logcat: &str) -> (i32, i32, Vec<String>) {
    let (crash_re, anr_re) = crash_regexes();
    let mut fatal_count = 0i32;
    let mut anr_count = 0i32;
    let mut events: Vec<String> = Vec::new();
    for line in logcat.split('\n') {
        let line = line.trim_end_matches('\r');
        if !crash_re.is_match(line) {
            continue;
        }
        let is_anr = anr_re.is_match(line);
        let kind = if is_anr {
            anr_count += 1;
            "anr"
        } else {
            fatal_count += 1;
            "crash"
        };
        if events.len() < 20 {
            events.push(format!("{kind}: {}", truncate_chars(line, 240)));
        }
    }
    (fatal_count, anr_count, events)
}

fn resumed_activity_regexes() -> &'static Vec<regex::Regex> {
    static RES: OnceLock<Vec<regex::Regex>> = OnceLock::new();
    RES.get_or_init(|| {
        vec![
            regex::Regex::new(r"topResumedActivity=ActivityRecord\{[^\s}]+\s+\S+\s+([^\s}]+)").expect("valid regex"),
            regex::Regex::new(r"mResumedActivity:\s*ActivityRecord\{[^\s}]+\s+\S+\s+([^\s}]+)").expect("valid regex"),
            regex::Regex::new(r"ResumedActivity:\s*ActivityRecord\{[^\s}]+\s+\S+\s+([^\s}]+)").expect("valid regex"),
            regex::Regex::new(r"(?m)^\s*ACTIVITY\s+([A-Za-z0-9._]+/[A-Za-z0-9._$]+)").expect("valid regex"),
        ]
    })
}

/// Parses `dumpsys activity` output into `(package, activity_component)` where
/// `activity_component` is e.g. `com.demo/.MainActivity`.
pub fn parse_resumed_activity(dumpsys: &str) -> (String, String) {
    for re in resumed_activity_regexes() {
        if let Some(caps) = re.captures(dumpsys) {
            if let Some(m) = caps.get(1) {
                let component = m.as_str().trim();
                if component.is_empty() {
                    continue;
                }
                let package = component.split('/').next().unwrap_or("").to_string();
                return (package, component.to_string());
            }
        }
    }
    (String::new(), String::new())
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable(path: &Path) -> bool {
    path.is_file()
}

fn find_in_path(cmd: &str) -> Option<String> {
    if cmd.is_empty() {
        return None;
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(cmd);
        if is_executable(&candidate) {
            return Some(candidate.to_string_lossy().into_owned());
        }
    }
    None
}

/// Probes host capabilities for choosing the Android emulation backend.
pub fn probe_android_host(adb_bin: &str) -> Value {
    let kvm = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/kvm")
        .is_ok();
    let binder = Path::new("/dev/binder").exists() || Path::new("/dev/binderfs").exists();
    let ashmem = Path::new("/dev/ashmem").exists();
    let docker = find_in_path("docker");
    let adb_bin = adb_bin.trim();
    let adb_resolved = if adb_bin.is_empty() {
        None
    } else if adb_bin.contains('/') {
        if is_executable(Path::new(adb_bin)) {
            Some(adb_bin.to_string())
        } else {
            None
        }
    } else {
        find_in_path(adb_bin)
    };
    let recommended_backend = if docker.is_some() && kvm {
        "docker-kvm"
    } else if kvm {
        "kvm-host"
    } else if docker.is_some() && binder {
        "redroid"
    } else {
        "kvm-host-tcg"
    };
    let os = match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    };
    let arch = match std::env::consts::ARCH {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        other => other,
    };
    json!({
        "os": os,
        "arch": arch,
        "kvm": kvm,
        "binder": binder,
        "ashmem": ashmem,
        "docker": docker.is_some(),
        "adb": adb_resolved,
        "recommended_backend": recommended_backend,
    })
}

// ---------- Tests ----------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_protobuf_varint_roundtrip() {
        for value in [0u64, 1, 127, 128, 300, 16_384, u64::MAX] {
            let enc = encode_varint(value);
            let (dec, next) = decode_varint(&enc, 0).expect("decode varint");
            assert_eq!(dec, value);
            assert_eq!(next, enc.len());
        }
        assert!(decode_varint(&[], 0).is_err());
        assert!(decode_varint(&[0x80], 0).is_err());
        let overflow = [0x80u8; 11];
        assert!(decode_varint(&overflow, 0).is_err());
    }

    #[test]
    fn test_protobuf_field_roundtrip() {
        assert!(encode_field_varint(1, 0, false).is_empty());
        assert_eq!(encode_field_varint(1, 0, true), vec![0x08, 0x00]);
        assert!(encode_field_string(2, "").is_empty());

        let mut buf = Vec::new();
        buf.extend(encode_field_varint(1, 150, false));
        buf.extend(encode_field_string(2, "hello"));
        buf.extend(encode_field_bool(3, true, false));
        buf.extend(encode_field_double(4, -33.8688, true));
        let fields = parse_proto_fields(&buf).expect("parse fields");
        assert_eq!(fields.len(), 4);
        assert_eq!((fields[0].field, fields[0].wire_type, fields[0].varint), (1, 0, 150));
        assert_eq!((fields[1].field, fields[1].wire_type), (2, 2));
        assert_eq!(fields[1].bytes, b"hello");
        assert_eq!((fields[2].field, fields[2].varint), (3, 1));
        assert_eq!(fields[3].wire_type, 1);
        assert!((decode_double(fields[3].bytes) - (-33.8688)).abs() < 1e-9);

        // Nested bytes round-trip
        let inner = encode_field_string(1, "nested");
        let outer = encode_field_bytes(5, &inner);
        // Echo a value from the nested message via a second parser call
        let parsed = parse_proto_fields(&outer).unwrap();
        let nested = parse_proto_fields(parsed[0].bytes).unwrap();
        assert_eq!(nested[0].bytes, b"nested");
    }

    #[test]
    fn test_image_codec_roundtrip() {
        let req = encode_image_format(1, 540, 960);
        let fields = parse_proto_fields(&req).unwrap();
        assert!(fields.iter().any(|f| f.field == 1 && f.varint == 1));
        assert!(fields.iter().any(|f| f.field == 3 && f.varint == 540));
        assert!(fields.iter().any(|f| f.field == 4 && f.varint == 960));

        // Format 0 (PNG) omits field 1 like encodeFieldVarint(1, 0)
        let png_req = encode_image_format(0, 540, 960);
        let png_fields = parse_proto_fields(&png_req).unwrap();
        assert!(!png_fields.iter().any(|f| f.field == 1));

        let mut resp = Vec::new();
        resp.extend(encode_field_bytes(4, &[1, 2, 3, 4]));
        resp.extend(encode_field_varint(5, 7, true));
        let (image, seq) = decode_image_response(&resp).unwrap();
        assert_eq!(image, vec![1, 2, 3, 4]);
        assert_eq!(seq, 7);
    }

    #[test]
    fn test_touch_event_roundtrip() {
        let touches = [(0i32, 100i32, 200i32, 512i32), (1, 540, 960, 0)];
        let enc = encode_touch_event(&touches, 0);
        let dec = decode_touch_event(&enc).unwrap();
        assert_eq!(dec, touches.to_vec());
        let fields = parse_proto_fields(&enc).unwrap();
        assert_eq!(fields.iter().filter(|f| f.field == 1).count(), 2);
        assert!(!fields.iter().any(|f| f.field == 2));

        let with_display = encode_touch_event(&touches[..1], 2);
        let fields2 = parse_proto_fields(&with_display).unwrap();
        assert!(fields2.iter().any(|f| f.field == 2 && f.wire_type == 0 && f.varint == 2));
    }

    #[test]
    fn test_keyboard_event_roundtrip() {
        let enc = encode_keyboard_event(2, "Back", "");
        let (et, key, text) = decode_keyboard_event(&enc).unwrap();
        assert_eq!(et, 2);
        assert_eq!(key, "GoBack");
        assert_eq!(text, "");

        let enc_text = encode_keyboard_event(1, "ignored", "hello\nworld");
        let (et2, key2, text2) = decode_keyboard_event(&enc_text).unwrap();
        assert_eq!(et2, 1);
        assert_eq!(key2, "");
        assert_eq!(text2, "hello\nworld");

        let alias_enc = encode_keyboard_key_or_text(2, "enter");
        let (_, k, _) = decode_keyboard_event(&alias_enc).unwrap();
        assert_eq!(k, "Enter");

        let literal_enc = encode_keyboard_key_or_text(2, "hello world");
        let (_, k2, t2) = decode_keyboard_event(&literal_enc).unwrap();
        assert_eq!(k2, "");
        assert_eq!(t2, "hello world");
    }

    #[test]
    fn test_snapshot_list_and_package_roundtrip() {
        let snap1 = {
            let mut b = Vec::new();
            b.extend(encode_field_string(1, "clean_boot"));
            b.extend(encode_field_varint(3, 2, true));
            b.extend(encode_field_varint(4, 4096, true));
            b
        };
        let snap2 = {
            let mut b = Vec::new();
            b.extend(encode_field_string(1, "old_version"));
            b.extend(encode_field_varint(3, 1, true));
            b
        };
        let mut list = Vec::new();
        list.extend(encode_field_bytes(1, &snap1));
        list.extend(encode_field_bytes(1, &snap2));
        let decoded = decode_snapshot_list(&list).unwrap();
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0].id, "clean_boot");
        assert_eq!(decoded[0].status, "loaded");
        assert_eq!(decoded[0].size_bytes, 4096);
        assert_eq!(decoded[1].id, "old_version");
        assert_eq!(decoded[1].status, "incompatible");

        let mut pkg = Vec::new();
        pkg.extend(encode_field_string(1, "clean_boot"));
        pkg.extend(encode_field_bool(3, true, true));
        let decoded_pkg = decode_snapshot_package(&pkg).unwrap();
        assert_eq!(decoded_pkg.snapshot_id, "clean_boot");
        assert!(decoded_pkg.success);
        assert!(decoded_pkg.err.is_empty());
        assert!(check_snapshot_package(&decoded_pkg).is_ok());
    }

    #[test]
    fn test_grpc_framing_roundtrip() {
        let msg1 = frame_grpc_message(b"first");
        let msg2 = frame_grpc_message(b"");
        let msg3 = frame_grpc_message(&[0xab; 300]);
        assert_eq!(&msg1[..5], &[0, 0, 0, 0, 5]);
        assert_eq!(&msg1[5..], b"first");

        let mut combined = Vec::new();
        combined.extend_from_slice(&msg1);
        combined.extend_from_slice(&msg2);
        combined.extend_from_slice(&msg3);

        let mut dec = GrpcFrameDecoder::new();
        let mut out = Vec::new();
        // Feed in awkward chunk sizes split across the 5-byte header and payload.
        for chunk in combined.chunks(3) {
            out.extend(dec.push(chunk).unwrap());
        }
        assert_eq!(out.len(), 3);
        assert_eq!(out[0], b"first");
        assert_eq!(out[1], Vec::<u8>::new());
        assert_eq!(out[2], vec![0xab; 300]);

        let mut bad = GrpcFrameDecoder::new();
        assert!(bad.push(&[1, 0, 0, 0, 0]).is_err());
    }

    #[test]
    fn test_parse_android_ui_xml_basic() {
        let xml = r#"<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>
<hierarchy rotation="0">
  <node index="0" text="" resource-id="" class="android.widget.FrameLayout" package="com.demo" content-desc="" clickable="false" enabled="true" bounds="[0,0][1080,1920]">
    <node index="0" text="Save &amp; Continue &#x2764;" resource-id="com.demo:id/save" class="android.widget.Button" content-desc="save_button" clickable="true" enabled="true" checked="false" selected="true" focused="false" bounds="[100,200][500,300]" />
    <node index="1" text="secret" resource-id="com.demo:id/password" class="android.widget.EditText" content-desc="" password="true" clickable="true" enabled="true" bounds="[100,400][500,500]" />
    <node index="2" text="disabled btn" resource-id="" class="android.widget.Button" content-desc="" clickable="true" enabled="false" bounds="[100,600][300,700]" />
  </node>
</hierarchy>"#;
        let elements = parse_android_ui_xml(xml, 60);
        assert_eq!(elements.len(), 3);

        let save = &elements[0];
        assert_eq!(save.ref_id, "@e1");
        assert_eq!(save.role, "button");
        assert_eq!(save.name, "Save & Continue \u{2764}");
        assert_eq!(save.id.as_deref(), Some("save"));
        assert_eq!(save.value.as_deref(), Some("save_button"));
        assert_eq!(save.bounds, Some([100, 200, 500, 300]));
        assert_eq!((save.cx, save.cy), (300, 250));
        assert!(save.states.contains(&"clickable".to_string()));
        assert!(save.states.contains(&"selected".to_string()));
        assert_eq!(save.platform, "android");

        let pw = &elements[1];
        assert_eq!(pw.role, "input");
        assert_eq!(pw.name, "");
        assert!(pw.states.contains(&"password".to_string()));

        let disabled = &elements[2];
        assert_eq!(disabled.name, "disabled btn");
        assert!(disabled.states.contains(&"disabled".to_string()));

        // max_elements truncates interactive-first in document order
        let limited = parse_android_ui_xml(xml, 2);
        assert_eq!(limited.len(), 2);
        assert_eq!(limited[0].id.as_deref(), Some("save"));
        assert_eq!(limited[1].id.as_deref(), Some("password"));
        assert_eq!(limited[1].ref_id, "@e2");
    }

    #[test]
    fn test_parse_android_ui_xml_collapses_empty_wrapper() {
        let xml = r#"<hierarchy>
  <node text="" content-desc="" resource-id="" class="android.view.ViewGroup" clickable="true" bounds="[0,0][200,100]">
    <node text="Sign in" content-desc="" resource-id="com.demo:id/label" class="android.widget.TextView" clickable="false" bounds="[10,10][190,90]" />
  </node>
</hierarchy>"#;
        let elements = parse_android_ui_xml(xml, 10);
        assert_eq!(elements.len(), 1);
        assert_eq!(elements[0].role, "button");
        assert_eq!(elements[0].name, "Sign in");
        assert_eq!(elements[0].id.as_deref(), Some("label"));
        assert_eq!(elements[0].bounds, Some([0, 0, 200, 100]));
        assert_eq!(elements[0].cx, 100);
        assert_eq!(elements[0].cy, 50);
    }

    #[test]
    fn test_decode_xml_entities() {
        assert_eq!(
            decode_xml_entities("a &amp; b &lt;c&gt; &quot;d&quot; &apos;e&apos; &#65; &#x42;"),
            "a & b <c> \"d\" 'e' A B"
        );
        assert_eq!(decode_xml_entities("keep &unknown; and & bare"), "keep &unknown; and & bare");
    }

    #[test]
    fn test_validate_remote_path_cases() {
        assert_eq!(validate_remote_path("/sdcard/Download/test.txt").unwrap(), "/sdcard/Download/test.txt");
        assert_eq!(validate_remote_path("/data/local/tmp/ms-ui.xml").unwrap(), "/data/local/tmp/ms-ui.xml");
        assert_eq!(validate_remote_path("  /sdcard/a b.txt  ").unwrap(), "/sdcard/a b.txt");

        for bad in [
            "",
            "/sdcard/",
            "/sdcard/../etc/passwd",
            "/data/local/tmp/../sdcard/x",
            "/data/system/packages.xml",
            "/etc/passwd",
            "sdcard/relative.txt",
            "/sdcard/a;rm -rf /",
            "/sdcard/a|b",
            "/sdcard/a$b",
            "/sdcard/a`b",
            "/sdcard/a'b",
            "/sdcard/a\"b",
            "/sdcard/a\nb",
            "/sdcard/x\0y",
        ] {
            let err = validate_remote_path(bad).expect_err(&format!("should reject {bad:?}"));
            assert_eq!(err.code, "invalid_remote_path");
            assert_eq!(err.status, 400);
        }
    }

    #[test]
    fn test_scan_crashes_and_anrs() {
        let log = concat!(
            "01-01 00:00:00.000 I/App: ok\n",
            "01-01 00:00:01.000 E/AndroidRuntime: FATAL EXCEPTION: main\n",
            "01-01 00:00:02.000 E/ActivityManager: ANR in com.foo (com.foo/.Main)\n",
            "01-01 00:00:03.000 F/DEBUG: Fatal signal 11 (SIGSEGV), code 1, fault addr 0x0 in tid 123\n",
            "01-01 00:00:04.000 I/Other: SIGSEGV mentioned\n",
        );
        let (crash, anr, events) = scan_crashes_and_anrs(log);
        assert_eq!(crash, 3);
        assert_eq!(anr, 1);
        assert_eq!(events.len(), 4);
        assert!(events[0].starts_with("crash: "));
        assert!(events[1].starts_with("anr: "));
        assert!(events[2].starts_with("crash: "));

        let (c0, a0, e0) = scan_crashes_and_anrs("I/clean: nothing\n");
        assert_eq!((c0, a0), (0, 0));
        assert!(e0.is_empty());
    }

    #[test]
    fn test_parse_resumed_activity_variants() {
        let top = "  topResumedActivity=ActivityRecord{1a2b u0 com.thinkseek.msarm64/.MainActivity t42}";
        let (pkg, act) = parse_resumed_activity(top);
        assert_eq!(pkg, "com.thinkseek.msarm64");
        assert_eq!(act, "com.thinkseek.msarm64/.MainActivity");

        let mres = "  mResumedActivity: ActivityRecord{abcd u0 com.demo/.SettingsActivity t7}";
        let (pkg2, act2) = parse_resumed_activity(mres);
        assert_eq!(pkg2, "com.demo");
        assert_eq!(act2, "com.demo/.SettingsActivity");

        let activity_line = "  ACTIVITY com.demo/com.demo.Main$Inner 1234";
        let (pkg3, act3) = parse_resumed_activity(activity_line);
        assert_eq!(pkg3, "com.demo");
        assert_eq!(act3, "com.demo/com.demo.Main$Inner");

        assert_eq!(parse_resumed_activity("nothing here"), (String::new(), String::new()));
    }

    #[test]
    fn test_encode_gps_state() {
        let payload = encode_gps_state(37.4220, -122.0841, 0.0, 0.0, 0.0, 4, true);
        let fields = parse_proto_fields(&payload).unwrap();
        assert!(fields.iter().any(|f| f.field == 1 && f.varint == 1));
        let lat = fields.iter().find(|f| f.field == 2 && f.wire_type == 1).unwrap();
        let lon = fields.iter().find(|f| f.field == 3 && f.wire_type == 1).unwrap();
        assert!((decode_double(lat.bytes) - 37.4220).abs() < 1e-9);
        assert!((decode_double(lon.bytes) - (-122.0841)).abs() < 1e-9);
        assert!(fields.iter().any(|f| f.field == 7 && f.varint == 4));
    }

    #[test]
    fn test_vm_state_name() {
        assert_eq!(vm_state_name(1), "RUNNING");
        assert_eq!(vm_state_name(3), "PAUSED");
        assert_eq!(vm_state_name(99), "UNKNOWN");
    }

    #[test]
    fn test_probe_android_host_shape() {
        let v = probe_android_host("adb");
        for key in ["os", "arch", "kvm", "binder", "ashmem", "docker", "adb", "recommended_backend"] {
            assert!(v.get(key).is_some(), "missing key {key}");
        }
        let backend = v.get("recommended_backend").and_then(|x| x.as_str()).unwrap_or("");
        assert!(["docker-kvm", "kvm-host", "redroid", "kvm-host-tcg"].contains(&backend));
    }

    #[tokio::test]
    async fn test_persistent_shell_reap_exited_reaps_dead_child() {
        let shell = PersistentAdbShell::new("sh", "");
        let child = Command::new("sh")
            .args(["-c", "exit 0"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sh");
        let pid = child.id().expect("child pid");
        {
            let mut st = shell.state.lock().await;
            st.child = Some(child);
        }
        // Give the short-lived child a moment to become an exited zombie before reaping.
        let mut reaped = 0;
        for _ in 0..40 {
            reaped = shell.reap_exited();
            if reaped > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(reaped, 1, "expected exited child {pid} to be reaped");
        assert_eq!(shell.reap_exited(), 0);
        assert!(shell.state.lock().await.child.is_none());
    }

    #[tokio::test]
    async fn test_wait_child_output_timeout_kills_and_reaps_child() {
        let child = Command::new("sh")
            .args(["-c", "sleep 10"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("spawn sleep");
        let pid = child.id().expect("sleep pid");
        let err = wait_child_output_timeout(child, Duration::from_millis(80), "timed out")
            .await
            .expect_err("must time out");
        assert_eq!(err, "timed out");
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "timed-out child pid {pid} must be reaped immediately with no zombie left"
        );
    }

    #[tokio::test]
    async fn test_persistent_shell_subshell_isolates_exit_and_cwd() {
        let shell = PersistentAdbShell::new("sh", "");
        // Wire a live local `sh` directly into ShellState so we test real subshell isolation without needing adb.
        let mut child = Command::new("sh")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .expect("spawn sh");
        let pid = child.id().expect("sh pid");
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        {
            let mut st = shell.state.lock().await;
            st.child = Some(child);
            st.stdin = Some(stdin);
            st.stdout = Some(BufReader::new(stdout));
        }

        let (rc1, out1) = {
            let mut st = shell.state.lock().await;
            shell.exec_locked(&mut st, "echo before; exit 7", 5_000).await.expect("exit inside subshell")
        };
        assert_eq!(rc1, 7);
        assert_eq!(out1.trim(), "before");

        let (rc2, out2) = {
            let mut st = shell.state.lock().await;
            assert_eq!(st.child.as_ref().and_then(|c| c.id()), Some(pid), "persistent shell pid must survive inner exit");
            shell.exec_locked(&mut st, "cd /tmp && pwd", 5_000).await.expect("cd inside subshell")
        };
        assert_eq!(rc2, 0);
        assert_eq!(out2.trim(), "/tmp");

        let (rc3, out3) = {
            let mut st = shell.state.lock().await;
            shell.exec_locked(&mut st, "pwd", 5_000).await.expect("pwd after subshell cd")
        };
        assert_eq!(rc3, 0);
        assert_ne!(out3.trim(), "/tmp", "inner subshell cd must not leak cwd into persistent shell");

        shell.stop().await;
    }
}
