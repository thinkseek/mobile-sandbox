#![allow(dead_code)]

//! Desktop KVM driver primitives for Windows 11 and Linux VMs.
//!
//! Mirrors `src/driver_desktop.mjs` and the desktop checkpoint / agent helpers in
//! `src/vm_fleet.mjs`:
//! - `PersistentQmpClient`: pooled Unix-socket QMP RPC with auto-reconnect.
//! - `PersistentVncClient`: pure-Rust RFB 3.8 raw framebuffer client with auto-reconnect.
//! - `DesktopAgentClient`: HTTP agent client with per-slot transient cooldown map.
//! - `DesktopCheckpointManager`: QMP-frozen atomic qcow2 checkpoint save/restore/list/delete.
//! - `ssh_exec` / `probe_desktop_host`: host helpers.

use crate::http_client::HttpPool;
use crate::types::{now_iso, now_ms, read_agent_token, ApiError};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Mutex as StdMutex;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpStream, UnixStream};

// ---------------------------------------------------------------------------
// PersistentQmpClient
// ---------------------------------------------------------------------------

struct QmpConn {
    reader: BufReader<UnixStream>,
}

fn qmp_err_desc(err: &Value) -> String {
    err.get("desc")
        .and_then(|v| v.as_str())
        .map(String::from)
        .unwrap_or_else(|| err.to_string())
}

async fn qmp_write_raw(reader: &mut BufReader<UnixStream>, bytes: &[u8]) -> Result<(), String> {
    let stream = reader.get_mut();
    tokio::time::timeout(Duration::from_secs(10), async {
        stream.write_all(bytes).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| "QMP write timeout".to_string())?
    .map_err(|e| format!("QMP write: {e}"))
}

async fn qmp_read_message(reader: &mut BufReader<UnixStream>) -> Result<Value, String> {
    loop {
        let mut line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(10), reader.read_line(&mut line))
            .await
            .map_err(|_| "QMP read timeout".to_string())?
            .map_err(|e| format!("QMP read: {e}"))?;
        if n == 0 {
            return Err("QMP socket closed".into());
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let msg: Value =
            serde_json::from_str(trimmed).map_err(|e| format!("invalid QMP JSON: {e}"))?;
        if msg.get("event").is_some() {
            continue;
        }
        return Ok(msg);
    }
}

impl QmpConn {
    async fn connect(sock_path: &Path) -> Result<Self, String> {
        let stream = tokio::time::timeout(Duration::from_secs(5), UnixStream::connect(sock_path))
            .await
            .map_err(|_| format!("QMP connect timeout {}", sock_path.display()))?
            .map_err(|e| format!("QMP connect {}: {e}", sock_path.display()))?;
        let mut reader = BufReader::new(stream);

        // Read greeting (skips any async event lines).
        let greeting = qmp_read_message(&mut reader).await?;
        if greeting.get("QMP").is_none() {
            return Err(format!("unexpected QMP greeting: {greeting}"));
        }

        qmp_write_raw(&mut reader, b"{\"execute\":\"qmp_capabilities\"}\n").await?;
        let caps = qmp_read_message(&mut reader).await?;
        if let Some(err) = caps.get("error") {
            return Err(format!("qmp_capabilities failed: {}", qmp_err_desc(err)));
        }
        Ok(Self { reader })
    }

    async fn send_and_recv(&mut self, line: &[u8]) -> Result<Value, String> {
        qmp_write_raw(&mut self.reader, line).await?;
        qmp_read_message(&mut self.reader).await
    }
}

fn is_valid_qcode(q: &str) -> bool {
    !q.is_empty()
        && q.len() <= 24
        && q.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Persistent Unix-socket QMP client with single auto-reconnect on broken pipe/EOF.
pub struct PersistentQmpClient {
    sock_path: PathBuf,
    conn: tokio::sync::Mutex<Option<QmpConn>>,
}

impl PersistentQmpClient {
    pub fn new(sock_path: impl Into<PathBuf>) -> Self {
        Self {
            sock_path: sock_path.into(),
            conn: tokio::sync::Mutex::new(None),
        }
    }

    pub fn sock_path(&self) -> &Path {
        &self.sock_path
    }

    /// Execute a QMP command. Returns the command's `return` payload. An `error`
    /// reply is surfaced as `Err`. Reconnects once on transport failure.
    pub async fn execute(&self, cmd: &str, args: Option<Value>) -> Result<Value, String> {
        let mut payload = json!({ "execute": cmd });
        if let Some(a) = args {
            payload["arguments"] = a;
        }
        let mut line = serde_json::to_string(&payload).map_err(|e| format!("encode QMP: {e}"))?;
        line.push('\n');
        let line_bytes = line.as_bytes();

        let mut guard = self.conn.lock().await;
        let mut last_err = String::new();
        for _attempt in 0..2 {
            if guard.is_none() {
                let conn = QmpConn::connect(&self.sock_path).await?;
                *guard = Some(conn);
            }
            let conn = guard.as_mut().expect("QMP connected");
            match conn.send_and_recv(line_bytes).await {
                Ok(msg) => {
                    if let Some(err) = msg.get("error") {
                        return Err(format!("QMP {cmd} failed: {}", qmp_err_desc(err)));
                    }
                    return Ok(msg.get("return").cloned().unwrap_or(Value::Null));
                }
                Err(e) => {
                    *guard = None;
                    last_err = e;
                }
            }
        }
        Err(last_err)
    }

    pub async fn stop(&self) -> Result<Value, String> {
        self.execute("stop", None).await
    }

    pub async fn cont(&self) -> Result<Value, String> {
        self.execute("cont", None).await
    }

    pub async fn system_powerdown(&self) -> Result<Value, String> {
        self.execute("system_powerdown", None).await
    }

    /// QMP `screendump` to a PPM file; reads the PPM bytes and removes the temp file.
    pub async fn screendump(&self, out_ppm: &Path) -> Result<Vec<u8>, String> {
        let filename = out_ppm.to_string_lossy().into_owned();
        let res = self
            .execute("screendump", Some(json!({ "filename": filename })))
            .await;
        let read = tokio::fs::read(out_ppm).await;
        let _ = tokio::fs::remove_file(out_ppm).await;
        res?;
        read.map_err(|e| format!("read screendump ppm {}: {e}", out_ppm.display()))
    }

    pub async fn send_key(&self, qcode: &str) -> Result<Value, String> {
        let key = qcode.trim().to_ascii_lowercase();
        if !is_valid_qcode(&key) {
            return Err(format!("invalid QMP qcode: {qcode}"));
        }
        self.execute(
            "send-key",
            Some(json!({ "keys": [{ "type": "qcode", "data": key }] })),
        )
        .await?;
        Ok(json!({ "ok": true, "key": key }))
    }
}

// ---------------------------------------------------------------------------
// PersistentVncClient (RFB 3.8, Raw encoding only)
// ---------------------------------------------------------------------------

const VNC_HANDSHAKE_TIMEOUT_SECS: u64 = 5;
const VNC_IO_TIMEOUT_SECS: u64 = 10;
const VNC_INCREMENTAL_POLL_MS: u64 = 35;

/// RFB 3.8 `SetPixelFormat` (20 bytes): type=0, 3B pad, then 16B `PIXEL_FORMAT` —
/// bpp=32, depth=24, big-endian=0, true-colour=1, RGB max 255 (BE u16),
/// shifts (`u8` each at pf offsets 10/11/12): red=16, green=8, blue=0, then 3B pad.
/// Negotiates little-endian bytes [B, G, R, X] on the wire.
const VNC_SET_PIXEL_FORMAT: [u8; 20] = [
    0, 0, 0, 0, // message-type + padding
    32, 24, 0, 1, // bits-per-pixel, depth, big-endian-flag, true-colour-flag
    0, 255, 0, 255, 0, 255, // red-max, green-max, blue-max (big-endian u16)
    16, 8, 0, // red-shift, green-shift, blue-shift (u8)
    0, 0, 0, // padding
];

/// Unpack little-endian BGRX 32bpp raw pixels (shifts 16/8/0) into an RGB888 framebuffer.
fn blit_bgrx32(dst_rgb: &mut [u8], dst_dims: (u32, u32), rect: (u32, u32, u32, u32), data: &[u8]) {
    let (dst_w, dst_h) = dst_dims;
    let (rx, ry, rw, rh) = rect;
    if rx >= dst_w || ry >= dst_h || rw == 0 || rh == 0 {
        return;
    }
    let max_y = rh.min(dst_h - ry) as usize;
    let max_x = rw.min(dst_w - rx) as usize;
    let rw_us = rw as usize;
    for y in 0..max_y {
        let s_base = y * rw_us * 4;
        let mut d = ((ry as usize) + y) * (dst_w as usize) * 3 + (rx as usize) * 3;
        for x in 0..max_x {
            let s = s_base + x * 4;
            if s + 4 > data.len() || d + 3 > dst_rgb.len() {
                return;
            }
            dst_rgb[d] = data[s + 2]; // R at bit 16
            dst_rgb[d + 1] = data[s + 1]; // G at bit 8
            dst_rgb[d + 2] = data[s]; // B at bit 0
            d += 3;
        }
    }
}

struct VncConn {
    stream: TcpStream,
    width: u32,
    height: u32,
    rgb: Vec<u8>,
    has_full_frame: bool,
    pending_inc: bool,
    frame_gen: u64,
    cached_png: Option<(u64, Vec<u8>)>,
}

async fn vnc_read_exact(
    stream: &mut TcpStream,
    buf: &mut [u8],
    timeout_secs: u64,
    what: &str,
) -> Result<(), String> {
    tokio::time::timeout(Duration::from_secs(timeout_secs), stream.read_exact(buf))
        .await
        .map_err(|_| format!("VNC {what} timeout"))?
        .map_err(|e| format!("VNC {what}: {e}"))?;
    Ok(())
}

async fn vnc_write_all(stream: &mut TcpStream, buf: &[u8], what: &str) -> Result<(), String> {
    tokio::time::timeout(Duration::from_secs(VNC_HANDSHAKE_TIMEOUT_SECS), async {
        stream.write_all(buf).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| format!("VNC {what} timeout"))?
    .map_err(|e| format!("VNC {what}: {e}"))
}

impl VncConn {
    async fn connect(host: &str, port: u16) -> Result<Self, String> {
        let stream = tokio::time::timeout(
            Duration::from_secs(VNC_HANDSHAKE_TIMEOUT_SECS),
            TcpStream::connect((host, port)),
        )
        .await
        .map_err(|_| format!("VNC connect timeout {host}:{port}"))?
        .map_err(|e| format!("VNC connect {host}:{port}: {e}"))?;
        let _ = stream.set_nodelay(true);
        let mut conn = Self {
            stream,
            width: 0,
            height: 0,
            rgb: Vec::new(),
            has_full_frame: false,
            pending_inc: false,
            frame_gen: 0,
            cached_png: None,
        };

        // Protocol version.
        let mut ver = [0u8; 12];
        vnc_read_exact(
            &mut conn.stream,
            &mut ver,
            VNC_HANDSHAKE_TIMEOUT_SECS,
            "server version",
        )
        .await?;
        if !ver.starts_with(b"RFB ") {
            return Err(format!(
                "invalid VNC server version: {}",
                String::from_utf8_lossy(&ver)
            ));
        }
        vnc_write_all(&mut conn.stream, b"RFB 003.008\n", "client version").await?;

        // Security types.
        let mut nbuf = [0u8; 1];
        vnc_read_exact(
            &mut conn.stream,
            &mut nbuf,
            VNC_HANDSHAKE_TIMEOUT_SECS,
            "security types",
        )
        .await?;
        let n = nbuf[0] as usize;
        if n == 0 {
            return Err("VNC server rejected connection (0 security types)".into());
        }
        let mut types = vec![0u8; n];
        vnc_read_exact(
            &mut conn.stream,
            &mut types,
            VNC_HANDSHAKE_TIMEOUT_SECS,
            "security type list",
        )
        .await?;
        if !types.contains(&1) {
            return Err("VNC server does not allow None auth".into());
        }
        vnc_write_all(&mut conn.stream, &[1u8], "security selection").await?;

        // SecurityResult.
        let mut sres = [0u8; 4];
        vnc_read_exact(
            &mut conn.stream,
            &mut sres,
            VNC_HANDSHAKE_TIMEOUT_SECS,
            "security result",
        )
        .await?;
        let code = u32::from_be_bytes(sres);
        if code != 0 {
            return Err(format!("VNC auth failed ({code})"));
        }

        // ClientInit(shared=1).
        vnc_write_all(&mut conn.stream, &[1u8], "client init").await?;

        // ServerInit.
        let mut init = [0u8; 24];
        vnc_read_exact(
            &mut conn.stream,
            &mut init,
            VNC_HANDSHAKE_TIMEOUT_SECS,
            "server init",
        )
        .await?;
        let width = u16::from_be_bytes([init[0], init[1]]) as u32;
        let height = u16::from_be_bytes([init[2], init[3]]) as u32;
        let name_len = u32::from_be_bytes([init[20], init[21], init[22], init[23]]) as usize;
        if name_len > 16 * 1024 * 1024 {
            return Err("VNC server name too large".into());
        }
        if name_len > 0 {
            let mut name = vec![0u8; name_len];
            vnc_read_exact(
                &mut conn.stream,
                &mut name,
                VNC_HANDSHAKE_TIMEOUT_SECS,
                "server name",
            )
            .await?;
        }
        if width == 0 || height == 0 || width > 16384 || height > 16384 {
            return Err(format!("invalid VNC framebuffer size {width}x{height}"));
        }
        conn.width = width;
        conn.height = height;
        conn.rgb = vec![0u8; (width as usize) * (height as usize) * 3];

        // SetPixelFormat: 32bpp little-endian BGRX (shifts 16/8/0).
        vnc_write_all(
            &mut conn.stream,
            &VNC_SET_PIXEL_FORMAT,
            "set pixel format",
        )
        .await?;

        // SetEncodings: Raw (0) only.
        let mut enc = [0u8; 8];
        enc[0] = 2;
        enc[2..4].copy_from_slice(&1u16.to_be_bytes());
        enc[4..8].copy_from_slice(&0i32.to_be_bytes());
        vnc_write_all(&mut conn.stream, &enc, "set encodings").await?;

        Ok(conn)
    }

    async fn request_update(&mut self, incremental: bool) -> Result<(), String> {
        let mut m = [0u8; 10];
        m[0] = 3; // FramebufferUpdateRequest
        m[1] = if incremental { 1 } else { 0 };
        m[6..8].copy_from_slice(&(self.width as u16).to_be_bytes());
        m[8..10].copy_from_slice(&(self.height as u16).to_be_bytes());
        vnc_write_all(&mut self.stream, &m, "framebuffer update request").await
    }

    /// Read one FramebufferUpdate (or return `Ok(false)` if `poll_ms` is set and no
    /// dirty-rect message arrives within `poll_ms`, leaving the stream intact).
    async fn read_update(&mut self, mut poll_ms: Option<u64>) -> Result<bool, String> {
        loop {
            let mut t = [0u8; 1];
            if let Some(ms) = poll_ms {
                match tokio::time::timeout(Duration::from_millis(ms), self.stream.read_exact(&mut t)).await {
                    Ok(Ok(_)) => {
                        // Once the server starts sending a response burst (e.g. Bell/CutText
                        // preceding FramebufferUpdate), read the full burst with normal IO timeout.
                        poll_ms = None;
                    }
                    Ok(Err(e)) => return Err(format!("VNC message type: {e}")),
                    Err(_) => return Ok(false),
                }
            } else {
                vnc_read_exact(
                    &mut self.stream,
                    &mut t,
                    VNC_IO_TIMEOUT_SECS,
                    "message type",
                )
                .await?;
            }
            match t[0] {
                0 => {
                    // FramebufferUpdate: 1 padding byte + 2 byte rect count.
                    let mut hdr = [0u8; 3];
                    vnc_read_exact(
                        &mut self.stream,
                        &mut hdr,
                        VNC_IO_TIMEOUT_SECS,
                        "update header",
                    )
                    .await?;
                    let n_rects = u16::from_be_bytes([hdr[1], hdr[2]]) as usize;
                    let mut rects: Vec<(u32, u32, u32, u32, Vec<u8>)> =
                        Vec::with_capacity(n_rects);
                    for _ in 0..n_rects {
                        let mut rh = [0u8; 12];
                        vnc_read_exact(
                            &mut self.stream,
                            &mut rh,
                            VNC_IO_TIMEOUT_SECS,
                            "rectangle header",
                        )
                        .await?;
                        let rx = u16::from_be_bytes([rh[0], rh[1]]) as u32;
                        let ry = u16::from_be_bytes([rh[2], rh[3]]) as u32;
                        let rw = u16::from_be_bytes([rh[4], rh[5]]) as u32;
                        let rhh = u16::from_be_bytes([rh[6], rh[7]]) as u32;
                        let enc_type = i32::from_be_bytes([rh[8], rh[9], rh[10], rh[11]]);
                        if enc_type != 0 {
                            return Err(format!("unsupported VNC encoding {enc_type}"));
                        }
                        let byte_len = (rw as usize)
                            .saturating_mul(rhh as usize)
                            .saturating_mul(4);
                        let mut data = vec![0u8; byte_len];
                        if byte_len > 0 {
                            vnc_read_exact(
                                &mut self.stream,
                                &mut data,
                                VNC_IO_TIMEOUT_SECS,
                                "rectangle pixels",
                            )
                            .await?;
                        }
                        rects.push((rx, ry, rw, rhh, data));
                    }
                    let changed = !rects.is_empty();
                    for (rx, ry, rw, rh, data) in rects {
                        let dims = (self.width, self.height);
                        blit_bgrx32(&mut self.rgb, dims, (rx, ry, rw, rh), &data);
                    }
                    self.has_full_frame = true;
                    self.pending_inc = false;
                    if changed {
                        self.frame_gen = self.frame_gen.wrapping_add(1);
                        self.cached_png = None;
                    }
                    return Ok(true);
                }
                1 => {
                    // SetColourMapEntries: padding(1), first-colour(2), num-colours(2), RGB triplets.
                    let mut hdr = [0u8; 5];
                    vnc_read_exact(
                        &mut self.stream,
                        &mut hdr,
                        VNC_IO_TIMEOUT_SECS,
                        "colour map header",
                    )
                    .await?;
                    let count = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                    let mut data = vec![0u8; count * 6];
                    if !data.is_empty() {
                        vnc_read_exact(
                            &mut self.stream,
                            &mut data,
                            VNC_IO_TIMEOUT_SECS,
                            "colour map",
                        )
                        .await?;
                    }
                }
                2 => {} // Bell
                3 => {
                    // ServerCutText: padding(3), length(4), text.
                    let mut hdr = [0u8; 7];
                    vnc_read_exact(
                        &mut self.stream,
                        &mut hdr,
                        VNC_IO_TIMEOUT_SECS,
                        "cut text header",
                    )
                    .await?;
                    let len = u32::from_be_bytes([hdr[3], hdr[4], hdr[5], hdr[6]]) as usize;
                    if len > 16 * 1024 * 1024 {
                        return Err("VNC cut text too large".into());
                    }
                    let mut data = vec![0u8; len];
                    if len > 0 {
                        vnc_read_exact(
                            &mut self.stream,
                            &mut data,
                            VNC_IO_TIMEOUT_SECS,
                            "cut text",
                        )
                        .await?;
                    }
                }
                other => return Err(format!("unexpected VNC message type {other}")),
            }
        }
    }
}

/// Persistent RFB 3.8 raw framebuffer client with a persistent RGB888 framebuffer.
pub struct PersistentVncClient {
    host: String,
    port: u16,
    conn: tokio::sync::Mutex<Option<VncConn>>,
}

impl PersistentVncClient {
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
            conn: tokio::sync::Mutex::new(None),
        }
    }

    pub fn new_local(port: u16) -> Self {
        Self::new("127.0.0.1", port)
    }

    /// Request and apply a framebuffer update, returning `(width, height, rgb888)`.
    /// Keeps an open incremental dirty-rect stream once the first full frame has been
    /// fetched so unchanged desktops return in <=25ms instead of stalling 3s in QEMU.
    /// Reconnects once if the connection drops.
    pub async fn capture_rgb(&self, incremental: bool) -> Result<(u32, u32, Vec<u8>), String> {
        let (w, h, rgb, _gen) = self.capture_inner(incremental, Some(250)).await?;
        Ok((w, h, rgb))
    }

    /// Capture a PNG frame backed by the persistent incremental framebuffer; skips
    /// re-encoding when `frame_gen` is unchanged since the last capture.
    pub async fn capture_png(&self, wait_dirty: bool) -> Result<(u32, u32, Vec<u8>, bool), String> {
        let poll_ms = if wait_dirty { VNC_INCREMENTAL_POLL_MS } else { 5 };
        let mut guard = self.conn.lock().await;
        let mut last_err = String::new();
        for _attempt in 0..2 {
            if guard.is_none() {
                let conn = VncConn::connect(&self.host, self.port).await?;
                *guard = Some(conn);
            }
            let conn = guard.as_mut().expect("VNC connected");
            match conn.sync_frame(true, Some(poll_ms)).await {
                Ok(()) => {
                    let w = conn.width;
                    let h = conn.height;
                    let gen = conn.frame_gen;
                    if let Some((cgen, ref png)) = conn.cached_png {
                        if cgen == gen {
                            return Ok((w, h, png.clone(), true));
                        }
                    }
                    let rgb = conn.rgb.clone();
                    drop(guard);
                    let png = tokio::task::spawn_blocking(move || crate::pixel::encode_png_rgb(w, h, &rgb))
                        .await
                        .map_err(|e| e.to_string())??;
                    let mut guard2 = self.conn.lock().await;
                    if let Some(c2) = guard2.as_mut() {
                        if c2.frame_gen == gen {
                            c2.cached_png = Some((gen, png.clone()));
                        }
                    }
                    return Ok((w, h, png, false));
                }
                Err(e) => {
                    *guard = None;
                    last_err = e;
                }
            }
        }
        Err(last_err)
    }

    async fn capture_inner(&self, incremental: bool, poll_ms: Option<u64>) -> Result<(u32, u32, Vec<u8>, u64), String> {
        let mut guard = self.conn.lock().await;
        let mut last_err = String::new();
        for _attempt in 0..2 {
            if guard.is_none() {
                let conn = VncConn::connect(&self.host, self.port).await?;
                *guard = Some(conn);
            }
            let conn = guard.as_mut().expect("VNC connected");
            match conn.sync_frame(incremental, poll_ms).await {
                Ok(()) => return Ok((conn.width, conn.height, conn.rgb.clone(), conn.frame_gen)),
                Err(e) => {
                    *guard = None;
                    last_err = e;
                }
            }
        }
        Err(last_err)
    }
}

impl VncConn {
    async fn sync_frame(&mut self, incremental: bool, poll_ms: Option<u64>) -> Result<(), String> {
        if !self.has_full_frame || !incremental {
            self.request_update(false).await?;
            self.read_update(None).await?;
            // Immediately arm incremental dirty-rect notifications for subsequent captures.
            let _ = self.request_update(true).await;
            self.pending_inc = true;
            return Ok(());
        }
        if !self.pending_inc {
            self.request_update(true).await?;
            self.pending_inc = true;
        }
        if self.read_update(poll_ms).await? {
            // Re-arm and drain up to 2 coalesced follow-up dirty rects non-blockingly.
            let _ = self.request_update(true).await;
            self.pending_inc = true;
            for _ in 0..2 {
                if !self.read_update(Some(2)).await? {
                    break;
                }
                let _ = self.request_update(true).await;
                self.pending_inc = true;
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// DesktopAgentClient
// ---------------------------------------------------------------------------

pub const DIRECT_PORT_COOLDOWN_MS: u64 = 15_000;

/// HTTP client for the per-VM desktop agent with per-slot transient cooldown map.
pub struct DesktopAgentClient {
    token: String,
    pool: HttpPool,
    cooldown_ms: u64,
    cooldown: StdMutex<HashMap<String, u64>>,
}

impl DesktopAgentClient {
    pub fn new(token: impl Into<String>) -> Self {
        Self::with_cooldown_ms(token, DIRECT_PORT_COOLDOWN_MS)
    }

    pub fn with_cooldown_ms(token: impl Into<String>, cooldown_ms: u64) -> Self {
        Self {
            token: token.into(),
            pool: HttpPool::new(),
            cooldown_ms,
            cooldown: StdMutex::new(HashMap::new()),
        }
    }

    pub fn cooldown_ms(&self) -> u64 {
        self.cooldown_ms
    }

    pub fn is_cooling(&self, slot: &str) -> bool {
        let now = now_ms();
        match self.cooldown.lock() {
            Ok(map) => map.get(slot).map(|retry_after| now < *retry_after).unwrap_or(false),
            Err(_) => false,
        }
    }

    pub fn mark_fail(&self, slot: &str) {
        if let Ok(mut map) = self.cooldown.lock() {
            map.insert(slot.to_string(), now_ms().saturating_add(self.cooldown_ms));
        }
    }

    pub fn mark_ok(&self, slot: &str) {
        if let Ok(mut map) = self.cooldown.lock() {
            map.remove(slot);
        }
    }

    fn headers(&self) -> Vec<(&str, &str)> {
        let mut headers = Vec::new();
        if !self.token.is_empty() {
            headers.push(("X-Agent-Token", self.token.as_str()));
        }
        headers
    }

    fn note_transport_err(&self, slot: &str, err: &str) {
        let low = err.to_ascii_lowercase();
        if low.contains("connection refused")
            || low.contains("connection reset")
            || low.contains("broken pipe")
            || low.starts_with("connect ")
        {
            self.mark_fail(slot);
        }
    }

    pub async fn get_json(
        &self,
        slot: &str,
        port: u16,
        path: &str,
        timeout_ms: u64,
    ) -> Result<(u16, Value), String> {
        if self.is_cooling(slot) {
            return Err(format!("direct port for {slot} is cooling down"));
        }
        let url = format!("http://127.0.0.1:{port}{path}");
        let headers = self.headers();
        match self.pool.get_json(&url, &headers, timeout_ms).await {
            Ok(v) => {
                self.mark_ok(slot);
                Ok(v)
            }
            Err(e) => {
                self.note_transport_err(slot, &e);
                Err(e)
            }
        }
    }

    pub async fn post_json(
        &self,
        slot: &str,
        port: u16,
        path: &str,
        payload: &Value,
        timeout_ms: u64,
    ) -> Result<(u16, Value), String> {
        if self.is_cooling(slot) {
            return Err(format!("direct port for {slot} is cooling down"));
        }
        let url = format!("http://127.0.0.1:{port}{path}");
        let headers = self.headers();
        match self.pool.post_json(&url, &headers, payload, timeout_ms).await {
            Ok(v) => {
                self.mark_ok(slot);
                Ok(v)
            }
            Err(e) => {
                self.note_transport_err(slot, &e);
                Err(e)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// DesktopCheckpointManager (QMP-frozen atomic qcow2 checkpoints)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckpointInfo {
    pub name: String,
    pub bytes: u64,
    pub qmp_frozen: bool,
    pub created_at: Option<String>,
}

struct SlotLock<'a> {
    mgr: &'a DesktopCheckpointManager,
    slot: String,
}

impl Drop for SlotLock<'_> {
    fn drop(&mut self) {
        self.mgr.release_slot(&self.slot);
    }
}

fn is_valid_checkpoint_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 64 || name == "." || name == ".." {
        return false;
    }
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn instance_dir(vm_tools_dir: &Path, vmid: u16) -> PathBuf {
    vm_tools_dir.join("instances").join(format!("vm-{vmid}"))
}

fn checkpoint_root(vm_tools_dir: &Path, vmid: u16) -> PathBuf {
    instance_dir(vm_tools_dir, vmid).join("checkpoints")
}

async fn run_systemctl(action: &str, unit: &str, timeout_ms: u64) -> Result<(), String> {
    let mut cmd = tokio::process::Command::new("systemctl");
    cmd.arg("--user")
        .arg(action)
        .arg(unit)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let child = cmd
        .spawn()
        .map_err(|e| format!("systemctl --user {action} {unit}: {e}"))?;
    let timeout_msg = format!("systemctl --user {action} {unit} timeout after {timeout_ms}ms");
    match crate::driver_android::wait_child_output_timeout(
        child,
        Duration::from_millis(timeout_ms.max(100)),
        &timeout_msg,
    )
    .await
    {
        Err(e) => Err(if e == timeout_msg {
            e
        } else {
            format!("systemctl --user {action} {unit}: {e}")
        }),
        Ok(out) => {
            if out.status.success() {
                Ok(())
            } else {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
                let detail = if !stderr.is_empty() {
                    stderr
                } else if !stdout.is_empty() {
                    stdout
                } else {
                    format!("exit status {}", out.status)
                };
                Err(detail)
            }
        }
    }
}

/// Copy via `cp --reflink=auto` into a sibling temp file, then atomically rename.
async fn atomic_copy_file(src: &Path, dst: &Path) -> Result<(), ApiError> {
    if let Some(parent) = dst.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| ApiError::internal(format!("mkdir {}: {e}", parent.display())))?;
    }
    let base_name = dst
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("copy");
    let tmp = dst.with_file_name(format!(
        "{}.{}.{}.tmp",
        base_name,
        std::process::id(),
        now_ms()
    ));

    let mut cmd = tokio::process::Command::new("cp");
    cmd.arg("--reflink=auto")
        .arg("--")
        .arg(src)
        .arg(&tmp)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    match cmd.output().await {
        Ok(out) if out.status.success() => {}
        Ok(out) => {
            let _ = tokio::fs::remove_file(&tmp).await;
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(ApiError::internal(format!(
                "atomic copy {} -> {} failed: {}",
                src.display(),
                dst.display(),
                stderr
            )));
        }
        Err(e) => {
            // Fallback when `cp` is unavailable on the host.
            let _ = tokio::fs::remove_file(&tmp).await;
            tokio::fs::copy(src, &tmp).await.map_err(|e2| {
                ApiError::internal(format!(
                    "copy {} -> {} failed (cp: {e}; fallback: {e2})",
                    src.display(),
                    dst.display()
                ))
            })?;
        }
    }
    if let Err(e) = tokio::fs::rename(&tmp, dst).await {
        let _ = tokio::fs::remove_file(&tmp).await;
        return Err(ApiError::internal(format!(
            "rename {} -> {}: {e}",
            tmp.display(),
            dst.display()
        )));
    }
    Ok(())
}

async fn copy_checkpoint_files(src_disk: &Path, src_vars: &Path, cp_dir: &Path) -> Result<(), ApiError> {
    atomic_copy_file(src_disk, &cp_dir.join("disk.qcow2")).await?;
    if tokio::fs::try_exists(src_vars).await.unwrap_or(false) {
        atomic_copy_file(src_vars, &cp_dir.join("vars.fd")).await?;
    }
    Ok(())
}

async fn wait_for_desktop_ready(agent_port: u16, timeout_ms: u64, token: &str) -> (bool, u64) {
    let start = now_ms();
    let deadline = start.saturating_add(timeout_ms);
    let pool = HttpPool::new();
    let url = format!("http://127.0.0.1:{agent_port}/health");
    let headers: Vec<(&str, &str)> = if token.is_empty() {
        Vec::new()
    } else {
        vec![("X-Agent-Token", token)]
    };
    while now_ms() < deadline {
        if let Ok((status, j)) = pool.get_json(&url, &headers, 2000).await {
            if status < 400 && j.get("ok").and_then(|v| v.as_bool()) == Some(true) {
                return (true, now_ms().saturating_sub(start));
            }
        }
        tokio::time::sleep(Duration::from_millis(800)).await;
    }
    (false, now_ms().saturating_sub(start))
}

pub struct DesktopCheckpointManager {
    locks: StdMutex<HashSet<String>>,
}

impl Default for DesktopCheckpointManager {
    fn default() -> Self {
        Self::new()
    }
}

impl DesktopCheckpointManager {
    pub fn new() -> Self {
        Self {
            locks: StdMutex::new(HashSet::new()),
        }
    }

    pub fn validate_checkpoint_name(name: &str) -> Result<String, ApiError> {
        let clean = name.trim();
        if !is_valid_checkpoint_name(clean) {
            return Err(ApiError::bad_request(
                "invalid_checkpoint_name",
                format!("invalid checkpoint name: {name}"),
            ));
        }
        Ok(clean.to_string())
    }

    fn acquire_slot<'a>(&'a self, slot: &str) -> Result<SlotLock<'a>, ApiError> {
        let mut set = self
            .locks
            .lock()
            .map_err(|_| ApiError::internal("checkpoint lock poisoned"))?;
        if set.contains(slot) {
            return Err(ApiError::conflict(
                "checkpoint_busy",
                format!("checkpoint operation already in progress for {slot}"),
            )
            .with_extra(json!({ "slot": slot })));
        }
        set.insert(slot.to_string());
        Ok(SlotLock {
            mgr: self,
            slot: slot.to_string(),
        })
    }

    fn release_slot(&self, slot: &str) {
        if let Ok(mut set) = self.locks.lock() {
            set.remove(slot);
        }
    }

    pub fn list(&self, vm_tools_dir: &Path, vmid: u16) -> Result<Vec<CheckpointInfo>, ApiError> {
        let cp_root = checkpoint_root(vm_tools_dir, vmid);
        let mut out = Vec::new();
        let rd = match std::fs::read_dir(&cp_root) {
            Ok(r) => r,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
            Err(e) => {
                return Err(ApiError::internal(format!(
                    "read checkpoints dir {}: {e}",
                    cp_root.display()
                )))
            }
        };
        for entry in rd {
            let Ok(entry) = entry else { continue };
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let meta: Value = std::fs::read_to_string(path.join("meta.json"))
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_else(|| json!({}));
            let bytes = std::fs::metadata(path.join("disk.qcow2"))
                .map(|m| m.len())
                .unwrap_or(0);
            let qmp_frozen = meta
                .get("qmp_frozen")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let created_at = meta
                .get("created_at")
                .and_then(|v| v.as_str())
                .map(String::from);
            out.push(CheckpointInfo {
                name,
                bytes,
                qmp_frozen,
                created_at,
            });
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    pub async fn save(
        &self,
        vm_tools_dir: &Path,
        vmid: u16,
        slot: &str,
        platform: &str,
        qmp_client: Option<&PersistentQmpClient>,
        name: &str,
    ) -> Result<Value, ApiError> {
        let clean = Self::validate_checkpoint_name(name)?;
        let _guard = self.acquire_slot(slot)?;
        let inst_dir = instance_dir(vm_tools_dir, vmid);
        let cp_dir = inst_dir.join("checkpoints").join(&clean);
        let src_disk = inst_dir.join("disk.qcow2");
        let src_vars = inst_dir.join("vars.fd");
        if !tokio::fs::try_exists(&src_disk).await.unwrap_or(false) {
            return Err(ApiError::not_found(
                "checkpoint_source_missing",
                format!("disk image not found: {}", src_disk.display()),
            ));
        }
        tokio::fs::create_dir_all(&cp_dir)
            .await
            .map_err(|e| ApiError::internal(format!("mkdir checkpoint dir: {e}")))?;

        // Freeze vCPUs before copying so qcow2 L1/L2 tables stay consistent.
        let mut qmp_frozen = false;
        if let Some(qmp) = qmp_client {
            if qmp.stop().await.is_ok() {
                qmp_frozen = true;
            }
        }
        let copy_res = copy_checkpoint_files(&src_disk, &src_vars, &cp_dir).await;
        // ALWAYS resume vCPUs after copy attempt (success or error).
        if qmp_frozen {
            if let Some(qmp) = qmp_client {
                let _ = qmp.cont().await;
            }
        }
        copy_res?;

        let bytes = tokio::fs::metadata(cp_dir.join("disk.qcow2"))
            .await
            .map(|m| m.len())
            .unwrap_or(0);
        let meta = json!({
            "slot": slot,
            "platform": platform,
            "name": clean,
            "bytes": bytes,
            "qmp_frozen": qmp_frozen,
            "created_at": now_iso(),
        });
        let meta_path = cp_dir.join("meta.json");
        let meta_tmp = cp_dir.join(format!("meta.json.{}.tmp", std::process::id()));
        let meta_text = format!(
            "{}\n",
            serde_json::to_string_pretty(&meta).unwrap_or_else(|_| meta.to_string())
        );
        tokio::fs::write(&meta_tmp, meta_text)
            .await
            .map_err(|e| ApiError::internal(format!("write meta.json: {e}")))?;
        tokio::fs::rename(&meta_tmp, &meta_path)
            .await
            .map_err(|e| ApiError::internal(format!("rename meta.json: {e}")))?;

        Ok(json!({
            "ok": true,
            "slot": slot,
            "platform": platform,
            "action": "save",
            "name": clean,
            "bytes": bytes,
            "qmp_frozen": qmp_frozen,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn restore(
        &self,
        vm_tools_dir: &Path,
        vmid: u16,
        slot: &str,
        platform: &str,
        name: &str,
        unit: &str,
        agent_port: u16,
        wait_ready: bool,
    ) -> Result<Value, ApiError> {
        let clean = Self::validate_checkpoint_name(name)?;
        let _guard = self.acquire_slot(slot)?;
        let inst_dir = instance_dir(vm_tools_dir, vmid);
        let cp_dir = inst_dir.join("checkpoints").join(&clean);
        let cp_disk = cp_dir.join("disk.qcow2");
        if !tokio::fs::try_exists(&cp_disk).await.unwrap_or(false) {
            return Err(ApiError::not_found(
                "checkpoint_not_found",
                format!("checkpoint not found: {clean}"),
            ));
        }
        if let Err(msg) = run_systemctl("stop", unit, 45_000).await {
            return Err(ApiError::new(
                500,
                "checkpoint_stop_failed",
                format!("failed to stop {unit} before restore: {msg}"),
            ));
        }
        atomic_copy_file(&cp_disk, &inst_dir.join("disk.qcow2")).await?;
        let cp_vars = cp_dir.join("vars.fd");
        if tokio::fs::try_exists(&cp_vars).await.unwrap_or(false) {
            atomic_copy_file(&cp_vars, &inst_dir.join("vars.fd")).await?;
        }
        if let Err(msg) = run_systemctl("start", unit, 30_000).await {
            return Err(ApiError::new(
                500,
                "checkpoint_start_failed",
                format!("failed to start {unit} after restore: {msg}"),
            ));
        }
        let token = read_agent_token(vm_tools_dir);
        let (ready, ready_ms) = if wait_ready {
            wait_for_desktop_ready(agent_port, 45_000, &token).await
        } else {
            (true, 0)
        };
        Ok(json!({
            "ok": ready,
            "slot": slot,
            "platform": platform,
            "action": "restore",
            "name": clean,
            "unit": unit,
            "ready": ready,
            "ready_ms": ready_ms,
        }))
    }

    pub async fn delete(
        &self,
        vm_tools_dir: &Path,
        vmid: u16,
        name: &str,
    ) -> Result<Value, ApiError> {
        let clean = Self::validate_checkpoint_name(name)?;
        let cp_dir = checkpoint_root(vm_tools_dir, vmid).join(&clean);
        let existed = match tokio::fs::symlink_metadata(&cp_dir).await {
            Ok(m) => {
                if m.is_dir() {
                    tokio::fs::remove_dir_all(&cp_dir)
                        .await
                        .map_err(|e| ApiError::internal(format!("remove checkpoint {clean}: {e}")))?;
                } else {
                    tokio::fs::remove_file(&cp_dir)
                        .await
                        .map_err(|e| ApiError::internal(format!("remove checkpoint {clean}: {e}")))?;
                }
                true
            }
            Err(_) => false,
        };
        Ok(json!({
            "ok": true,
            "action": "delete",
            "name": clean,
            "deleted": existed,
        }))
    }
}

// ---------------------------------------------------------------------------
// Host helpers
// ---------------------------------------------------------------------------

fn is_valid_ssh_user(user: &str) -> bool {
    !user.is_empty()
        && user.len() <= 64
        && user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Run a command over SSH against localhost. Returns `(exit_code, stdout, stderr)`.
pub async fn ssh_exec(
    port: u16,
    user: &str,
    key_path: &str,
    cmd: &str,
    timeout_ms: u64,
) -> Result<(i32, String, String), String> {
    if port == 0 {
        return Err(format!("invalid SSH port: {port}"));
    }
    if !is_valid_ssh_user(user) {
        return Err(format!("invalid SSH user: {user}"));
    }
    if cmd.is_empty() {
        return Err("ssh_exec requires command".into());
    }
    let mut c = tokio::process::Command::new("ssh");
    c.arg("-T")
        .arg("-o")
        .arg("BatchMode=yes")
        .arg("-o")
        .arg("StrictHostKeyChecking=no")
        .arg("-o")
        .arg("UserKnownHostsFile=/dev/null")
        .arg("-o")
        .arg("LogLevel=ERROR")
        .arg("-o")
        .arg("ConnectTimeout=5")
        .arg("-p")
        .arg(port.to_string());
    if !key_path.is_empty() {
        c.arg("-i").arg(key_path);
    }
    c.arg(format!("{user}@127.0.0.1"))
        .arg(cmd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let child = c.spawn().map_err(|e| format!("ssh spawn failed: {e}"))?;
    let timeout_msg = format!("ssh timeout after {timeout_ms}ms");
    let out = crate::driver_android::wait_child_output_timeout(
        child,
        Duration::from_millis(timeout_ms.max(100)),
        &timeout_msg,
    )
    .await
    .map_err(|e| if e == timeout_msg { e } else { format!("ssh {e}") })?;
    let code = out.status.code().unwrap_or(-1);
    Ok((
        code,
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

#[cfg(unix)]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    match std::fs::metadata(path) {
        Ok(m) => m.is_file() && (m.permissions().mode() & 0o111 != 0),
        Err(_) => false,
    }
}

#[cfg(not(unix))]
fn is_executable_file(path: &Path) -> bool {
    path.is_file()
}

fn find_bin(name: &str, vm_tools_dir: &Path) -> bool {
    if is_executable_file(&vm_tools_dir.join("bin").join(name)) {
        return true;
    }
    if let Ok(paths) = std::env::var("PATH") {
        for dir in std::env::split_paths(&paths) {
            if is_executable_file(&dir.join(name)) {
                return true;
            }
        }
    }
    false
}

fn read_trim(path: &str) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Probe host virtualization / desktop tooling capabilities.
pub fn probe_desktop_host(vm_tools_dir: &Path) -> Value {
    let kvm_rw = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/kvm")
        .is_ok();
    let nested = read_trim("/sys/module/kvm_intel/parameters/nested")
        .or_else(|| read_trim("/sys/module/kvm_amd/parameters/nested"));
    let nested_kvm = matches!(nested.as_deref(), Some("Y") | Some("1"));
    let images_dir = vm_tools_dir.join("images");
    let mut goldens = serde_json::Map::new();
    for (k, f) in [
        ("win11", "win11-24h2-golden.qcow2"),
        ("linux_debian12", "linux-debian12-golden.qcow2"),
        ("linux_debian13", "debian-13-generic-amd64.qcow2"),
    ] {
        let full = images_dir.join(f);
        let val = if full.exists() {
            Value::String(full.to_string_lossy().into_owned())
        } else {
            Value::Null
        };
        goldens.insert(k.to_string(), val);
    }
    let arch = match std::env::consts::ARCH {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        other => other,
    };
    json!({
        "os": std::env::consts::OS,
        "arch": arch,
        "kvm_rw": kvm_rw,
        "nested_kvm": nested_kvm,
        "vm_tools_dir": vm_tools_dir.to_string_lossy(),
        "qemu_bin": vm_tools_dir.join("bin/qemu-system-x86_64").exists(),
        "swtpm_bin": vm_tools_dir.join("bin/swtpm").exists(),
        "ffmpeg_bin": find_bin("ffmpeg", vm_tools_dir),
        "tesseract_bin": find_bin("tesseract", vm_tools_dir),
        "ovmf_secboot": vm_tools_dir.join("root/usr/share/OVMF/OVMF_CODE_4M.secboot.fd").exists(),
        "goldens": Value::Object(goldens),
    })
}

// ---------------------------------------------------------------------------
// Tests (in-process mock QMP / RFB / HTTP servers)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use tokio::net::{TcpListener, UnixListener};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_test_dir(tag: &str) -> PathBuf {
        let n = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("msdd-{}-{}-{}", std::process::id(), tag, n));
        std::fs::create_dir_all(&dir).expect("create test dir");
        dir
    }

    // ---------------- mock QMP server ----------------

    async fn spawn_mock_qmp(
        sock_path: PathBuf,
        max_connections: usize,
        close_after_cmds_on_first: Option<usize>,
        log: Arc<StdMutex<Vec<String>>>,
    ) -> tokio::task::JoinHandle<()> {
        let listener = UnixListener::bind(&sock_path).expect("bind mock qmp");
        tokio::spawn(async move {
            for conn_idx in 0..max_connections {
                let (stream, _) = listener.accept().await.expect("accept qmp");
                let log = log.clone();
                let close_after = if conn_idx == 0 {
                    close_after_cmds_on_first
                } else {
                    None
                };
                tokio::spawn(async move {
                    let mut reader = BufReader::new(stream);
                    let greeting = b"{\"QMP\":{\"version\":{\"qemu\":{\"major\":8,\"minor\":2,\"micro\":0}},\"capabilities\":[\"oob\"]}}\n";
                    let _ = reader.get_mut().write_all(greeting).await;
                    let _ = reader.get_mut().flush().await;
                    let mut caps_done = false;
                    let mut cmds_since_reply = 0usize;
                    loop {
                        let mut line = String::new();
                        let n = match reader.read_line(&mut line).await {
                            Ok(n) => n,
                            Err(_) => return,
                        };
                        if n == 0 {
                            return;
                        }
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        let msg: Value = match serde_json::from_str(trimmed) {
                            Ok(v) => v,
                            Err(_) => return,
                        };
                        let execute =
                            msg.get("execute").and_then(|v| v.as_str()).unwrap_or("");
                        if !caps_done {
                            if execute != "qmp_capabilities" {
                                return;
                            }
                            caps_done = true;
                            // async event before caps reply must be skipped
                            let _ = reader
                                .get_mut()
                                .write_all(b"{\"event\":\"NIC_RX_FILTER_CHANGED\",\"data\":{},\"timestamp\":{\"seconds\":1,\"microseconds\":0}}\n")
                                .await;
                            let _ = reader.get_mut().write_all(b"{\"return\":{}}\n").await;
                            let _ = reader.get_mut().flush().await;
                            continue;
                        }
                        if let Ok(mut lg) = log.lock() {
                            lg.push(execute.to_string());
                        }
                        // async event interleaved before every reply
                        let _ = reader
                            .get_mut()
                            .write_all(b"{\"event\":\"STOP\",\"data\":{},\"timestamp\":{\"seconds\":1,\"microseconds\":0}}\n")
                            .await;
                        let reply = match execute {
                            "query-status" => {
                                json!({"return":{"status":"running","running":true}})
                            }
                            "screendump" => {
                                if let Some(fname) = msg
                                    .pointer("/arguments/filename")
                                    .and_then(|v| v.as_str())
                                {
                                    let _ = std::fs::write(
                                        fname,
                                        b"P6\n2 1\n255\n\xff\x00\x00\x00\xff\x00",
                                    );
                                }
                                json!({"return":{}})
                            }
                            "bogus" => {
                                json!({"error":{"class":"CommandNotFound","desc":"bogus command"}})
                            }
                            _ => json!({"return":{}}),
                        };
                        let mut out = serde_json::to_string(&reply).unwrap();
                        out.push('\n');
                        let _ = reader.get_mut().write_all(out.as_bytes()).await;
                        let _ = reader.get_mut().flush().await;
                        cmds_since_reply += 1;
                        if let Some(limit) = close_after {
                            if cmds_since_reply >= limit {
                                return;
                            }
                        }
                    }
                });
            }
        })
    }

    #[tokio::test]
    async fn qmp_execute_skips_events_and_screendump() {
        let dir = temp_test_dir("qmp");
        let sock = dir.join("qmp.sock");
        let log = Arc::new(StdMutex::new(Vec::new()));
        let _server = spawn_mock_qmp(sock.clone(), 1, None, log.clone()).await;
        let client = PersistentQmpClient::new(&sock);

        let status = client.execute("query-status", None).await.unwrap();
        assert_eq!(status["status"], "running");
        assert_eq!(status["running"], true);

        // error reply surfaces as Err and keeps connection usable
        let err = client.execute("bogus", None).await.unwrap_err();
        assert!(err.contains("bogus command"), "unexpected error: {err}");

        client.stop().await.unwrap();
        client.cont().await.unwrap();
        client.system_powerdown().await.unwrap();
        let key = client.send_key("Enter").await.unwrap();
        assert_eq!(key["key"], "enter");
        assert!(client.send_key("bad key!").await.is_err());

        let ppm = dir.join("shot.ppm");
        let bytes = client.screendump(&ppm).await.unwrap();
        assert!(bytes.starts_with(b"P6\n2 1\n255\n"));
        assert_eq!(bytes.len(), b"P6\n2 1\n255\n".len() + 6);
        assert!(!ppm.exists(), "temp PPM must be removed");

        let cmds = log.lock().unwrap().clone();
        assert_eq!(
            cmds,
            vec![
                "query-status",
                "bogus",
                "stop",
                "cont",
                "system_powerdown",
                "send-key",
                "screendump"
            ]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn qmp_reconnects_once_on_eof() {
        let dir = temp_test_dir("qmp-reconn");
        let sock = dir.join("qmp.sock");
        let log = Arc::new(StdMutex::new(Vec::new()));
        let server = spawn_mock_qmp(sock.clone(), 2, Some(1), log.clone()).await;
        let client = PersistentQmpClient::new(&sock);

        let s1 = client.execute("query-status", None).await.unwrap();
        assert_eq!(s1["status"], "running");
        // first connection closed after one command -> second call reconnects
        let s2 = client.execute("query-status", None).await.unwrap();
        assert_eq!(s2["status"], "running");
        server.await.unwrap();
        let cmds = log.lock().unwrap().clone();
        assert_eq!(cmds, vec!["query-status", "query-status"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---------------- mock RFB 3.8 server ----------------

    #[test]
    fn vnc_set_pixel_format_wire_layout_and_true_rgb_unpack() {
        let spf = VNC_SET_PIXEL_FORMAT;
        assert_eq!(spf.len(), 20);
        assert_eq!(spf[0], 0, "SetPixelFormat message type");
        assert_eq!(&spf[1..4], &[0, 0, 0], "message padding");
        assert_eq!(&spf[4..8], &[32, 24, 0, 1], "bpp=32 depth=24 LE true-colour");
        assert_eq!(u16::from_be_bytes([spf[8], spf[9]]), 255);
        assert_eq!(u16::from_be_bytes([spf[10], spf[11]]), 255);
        assert_eq!(u16::from_be_bytes([spf[12], spf[13]]), 255);
        assert_eq!((spf[14], spf[15], spf[16]), (16, 8, 0), "u8 RGB shifts");
        assert_eq!(&spf[17..20], &[0, 0, 0], "pixel-format trailing padding");

        // Exact primary + non-primary colors packed as QEMU would with shifts 16/8/0.
        let pack = |(r, g, b): (u8, u8, u8)| -> [u8; 4] {
            (((r as u32) << 16) | ((g as u32) << 8) | (b as u32)).to_le_bytes()
        };
        let mut raw = Vec::new();
        for c in [
            (255, 0, 0),
            (0, 255, 0),
            (0, 0, 255),
            (0x12, 0x9a, 0x3c),
            (255, 0, 255), // pure magenta must stay magenta, not tint others
            (18, 53, 36),  // forest green keeps G channel dominant
        ] {
            raw.extend_from_slice(&pack(c));
        }
        let mut rgb = vec![0u8; 3 * 2 * 3];
        blit_bgrx32(&mut rgb, (3, 2), (0, 0, 3, 2), &raw[..3 * 2 * 4]);
        assert_eq!(
            rgb,
            vec![
                255, 0, 0, 0, 255, 0, 0, 0, 255,
                0x12, 0x9a, 0x3c, 255, 0, 255, 18, 53, 36,
            ]
        );
        // Non-zero destination offset and partial row width.
        let mut sub = vec![9u8; 4 * 3 * 3];
        blit_bgrx32(&mut sub, (4, 3), (2, 1, 2, 1), &raw[..2 * 4]);
        assert_eq!(&sub[18..24], &[255, 0, 0, 0, 255, 0]);
        // Round-trip through PNG encoder/decoder preserves exact RGB bytes.
        let png = crate::pixel::encode_png_rgb(3, 2, &rgb).unwrap();
        let dec = crate::pixel::decode_png_rgb(&png).unwrap();
        assert_eq!(dec.pixels, rgb);
    }

    fn encode_vnc_update(rects: &[(u16, u16, u16, u16, Vec<u8>)]) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(0u8);
        out.push(0u8);
        out.extend_from_slice(&(rects.len() as u16).to_be_bytes());
        for (x, y, w, h, data) in rects {
            out.extend_from_slice(&x.to_be_bytes());
            out.extend_from_slice(&y.to_be_bytes());
            out.extend_from_slice(&w.to_be_bytes());
            out.extend_from_slice(&h.to_be_bytes());
            out.extend_from_slice(&0i32.to_be_bytes());
            out.extend_from_slice(data);
        }
        out
    }

    async fn handle_mock_vnc_conn(stream: TcpStream, close_after_frames: Option<usize>) {
        let (mut rd, mut wr) = stream.into_split();
        wr.write_all(b"RFB 003.008\n").await.unwrap();
        let mut ver = [0u8; 12];
        rd.read_exact(&mut ver).await.unwrap();
        assert_eq!(&ver, b"RFB 003.008\n");
        // security types: count=1, type=1 (None)
        wr.write_all(&[1, 1]).await.unwrap();
        let mut sel = [0u8; 1];
        rd.read_exact(&mut sel).await.unwrap();
        assert_eq!(sel[0], 1);
        wr.write_all(&[0, 0, 0, 0]).await.unwrap(); // SecurityResult OK
        let mut ci = [0u8; 1];
        rd.read_exact(&mut ci).await.unwrap();
        assert_eq!(ci[0], 1); // ClientInit shared=1
        // ServerInit (2x2)
        let mut si = [0u8; 24];
        si[0..2].copy_from_slice(&2u16.to_be_bytes());
        si[2..4].copy_from_slice(&2u16.to_be_bytes());
        si[4] = 32;
        si[5] = 24;
        si[6] = 0;
        si[7] = 1;
        si[8..10].copy_from_slice(&255u16.to_be_bytes());
        si[10..12].copy_from_slice(&255u16.to_be_bytes());
        si[12..14].copy_from_slice(&255u16.to_be_bytes());
        si[14..16].copy_from_slice(&16u16.to_be_bytes());
        si[16..18].copy_from_slice(&8u16.to_be_bytes());
        si[18..20].copy_from_slice(&0u16.to_be_bytes());
        si[20..24].copy_from_slice(&0u32.to_be_bytes());
        wr.write_all(&si).await.unwrap();
        // SetPixelFormat: RFB PIXEL_FORMAT shifts are single u8 at offsets 14/15/16.
        let mut spf = [0u8; 20];
        rd.read_exact(&mut spf).await.unwrap();
        assert_eq!(spf, VNC_SET_PIXEL_FORMAT);
        assert_eq!(
            [spf[14], spf[15], spf[16]],
            [16, 8, 0],
            "red/green/blue shift offsets must be 14/15/16 (u8), padding 17..20"
        );
        // SetEncodings [Raw]
        let mut enc = [0u8; 8];
        rd.read_exact(&mut enc).await.unwrap();
        assert_eq!(enc[0], 2);
        assert_eq!(u16::from_be_bytes([enc[2], enc[3]]), 1);
        assert_eq!(i32::from_be_bytes([enc[4], enc[5], enc[6], enc[7]]), 0);

        // Pack pixels using the negotiated shifts (as QEMU does).
        let (rs, gs, bs) = (spf[14], spf[15], spf[16]);
        let negotiated_px = |r: u8, g: u8, b: u8| -> [u8; 4] {
            let px = ((r as u32) << rs) | ((g as u32) << gs) | ((b as u32) << bs);
            px.to_le_bytes()
        };
        let mut f0_data = Vec::new();
        f0_data.extend_from_slice(&negotiated_px(255, 0, 0));
        f0_data.extend_from_slice(&negotiated_px(0, 255, 0));
        f0_data.extend_from_slice(&negotiated_px(0, 0, 255));
        f0_data.extend_from_slice(&negotiated_px(255, 255, 255));
        let frame0 = vec![(0u16, 0u16, 2u16, 2u16, f0_data)];
        let frame1 = vec![(1u16, 0u16, 1u16, 1u16, negotiated_px(255, 255, 0).to_vec())];
        let mut frames_sent = 0usize;
        loop {
            let mut req = [0u8; 10];
            if rd.read_exact(&mut req).await.is_err() {
                return;
            }
            assert_eq!(req[0], 3);
            assert_eq!(u16::from_be_bytes([req[6], req[7]]), 2);
            assert_eq!(u16::from_be_bytes([req[8], req[9]]), 2);
            let update = if frames_sent == 0 { &frame0 } else { &frame1 };
            // interleave Bell, SetColourMapEntries, ServerCutText before update
            wr.write_all(&[2u8]).await.unwrap();
            wr.write_all(&[1u8, 0, 0, 0, 0, 0]).await.unwrap();
            wr.write_all(&[3u8, 0, 0, 0, 0, 0, 0, 5]).await.unwrap();
            wr.write_all(b"hello").await.unwrap();
            wr.write_all(&encode_vnc_update(update)).await.unwrap();
            frames_sent += 1;
            if let Some(limit) = close_after_frames {
                if frames_sent >= limit {
                    return;
                }
            }
        }
    }

    async fn spawn_mock_vnc(
        close_after_frames: Option<usize>,
        max_conns: usize,
    ) -> (u16, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = tokio::spawn(async move {
            for _ in 0..max_conns {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let close = close_after_frames;
                tokio::spawn(async move {
                    handle_mock_vnc_conn(stream, close).await;
                });
            }
        });
        (port, handle)
    }

    #[tokio::test]
    async fn vnc_capture_rgb_exact_pixels() {
        let (port, server) = spawn_mock_vnc(None, 1).await;
        let client = PersistentVncClient::new("127.0.0.1", port);
        let (w, h, rgb0) = client.capture_rgb(false).await.unwrap();
        assert_eq!((w, h), (2, 2));
        assert_eq!(rgb0, vec![255, 0, 0, 0, 255, 0, 0, 0, 255, 255, 255, 255]);
        let (w2, h2, rgb1) = client.capture_rgb(true).await.unwrap();
        assert_eq!((w2, h2), (2, 2));
        // persistent framebuffer: only pixel (1,0) updated to yellow
        assert_eq!(rgb1, vec![255, 0, 0, 255, 255, 0, 0, 0, 255, 255, 255, 255]);
        server.abort();
    }

    #[tokio::test]
    async fn vnc_reconnects_once_on_disconnect() {
        let (port, server) = spawn_mock_vnc(Some(1), 2).await;
        let client = PersistentVncClient::new_local(port);
        let (_, _, rgb0) = client.capture_rgb(false).await.unwrap();
        assert_eq!(rgb0, vec![255, 0, 0, 0, 255, 0, 0, 0, 255, 255, 255, 255]);
        // server closed connection after one frame; next capture must reconnect
        let (_, _, rgb1) = client.capture_rgb(false).await.unwrap();
        assert_eq!(rgb1, vec![255, 0, 0, 0, 255, 0, 0, 0, 255, 255, 255, 255]);
        server.await.unwrap();
    }

    // ---------------- mock HTTP agent server ----------------

    async fn spawn_mock_http(
        recorded: Arc<StdMutex<Vec<(String, String, String, String)>>>,
    ) -> (u16, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let recorded = recorded.clone();
                tokio::spawn(async move {
                    let mut reader = BufReader::new(stream);
                    loop {
                        let mut req_line = String::new();
                        let n = match reader.read_line(&mut req_line).await {
                            Ok(n) => n,
                            Err(_) => return,
                        };
                        if n == 0 {
                            return;
                        }
                        let mut parts = req_line.split_whitespace();
                        let method = parts.next().unwrap_or("").to_string();
                        let path = parts.next().unwrap_or("").to_string();
                        let mut content_length = 0usize;
                        let mut token = String::new();
                        loop {
                            let mut h = String::new();
                            let hn = match reader.read_line(&mut h).await {
                                Ok(n) => n,
                                Err(_) => return,
                            };
                            if hn == 0 || h == "\r\n" || h == "\n" {
                                break;
                            }
                            if let Some((k, v)) = h.split_once(':') {
                                let key = k.trim().to_ascii_lowercase();
                                let val = v.trim().to_string();
                                if key == "content-length" {
                                    content_length = val.parse().unwrap_or(0);
                                }
                                if key == "x-agent-token" {
                                    token = val;
                                }
                            }
                        }
                        let mut body = vec![0u8; content_length];
                        if content_length > 0 && reader.read_exact(&mut body).await.is_err() {
                            return;
                        }
                        recorded.lock().unwrap().push((
                            method.clone(),
                            path.clone(),
                            token.clone(),
                            String::from_utf8_lossy(&body).into_owned(),
                        ));
                        let resp_body =
                            format!("{{\"ok\":true,\"method\":\"{method}\",\"path\":\"{path}\"}}");
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
                            resp_body.len(),
                            resp_body
                        );
                        if reader.get_mut().write_all(resp.as_bytes()).await.is_err() {
                            return;
                        }
                        let _ = reader.get_mut().flush().await;
                    }
                });
            }
        });
        (port, handle)
    }

    #[tokio::test]
    async fn agent_http_token_and_cooldown() {
        assert_eq!(DIRECT_PORT_COOLDOWN_MS, 15_000);
        let default_client = DesktopAgentClient::new("t");
        assert_eq!(default_client.cooldown_ms(), 15_000);
        assert!(!default_client.is_cooling("win11-21"));
        default_client.mark_fail("win11-21");
        assert!(default_client.is_cooling("win11-21"));
        default_client.mark_ok("win11-21");
        assert!(!default_client.is_cooling("win11-21"));

        let recorded = Arc::new(StdMutex::new(Vec::new()));
        let (port, server) = spawn_mock_http(recorded.clone()).await;
        let client = DesktopAgentClient::new("secret-token");
        let (status, body) = client.get_json("win11-21", port, "/health", 2000).await.unwrap();
        assert_eq!(status, 200);
        assert_eq!(body["ok"], true);
        let (status, body) = client
            .post_json("win11-21", port, "/tap", &json!({"x": 10}), 2000)
            .await
            .unwrap();
        assert_eq!(status, 200);
        assert_eq!(body["path"], "/tap");
        let empty_client = DesktopAgentClient::new("");
        let _ = empty_client.get_json("win11-21", port, "/health", 2000).await.unwrap();
        let rec = recorded.lock().unwrap().clone();
        assert_eq!(rec[0].0, "GET");
        assert_eq!(rec[0].1, "/health");
        assert_eq!(rec[0].2, "secret-token");
        assert_eq!(rec[1].0, "POST");
        assert_eq!(rec[1].2, "secret-token");
        assert_eq!(rec[1].3, "{\"x\":10}");
        assert_eq!(rec[2].2, "");
        server.abort();

        // transient ECONNREFUSED triggers cooldown, then recovers after cooldown
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = probe.local_addr().unwrap().port();
        drop(probe);
        let short = DesktopAgentClient::with_cooldown_ms("", 80);
        let err = short
            .get_json("win11-22", closed_port, "/health", 500)
            .await
            .unwrap_err();
        let low = err.to_ascii_lowercase();
        assert!(
            low.contains("connection refused") || low.contains("connect "),
            "unexpected: {err}"
        );
        assert!(short.is_cooling("win11-22"));
        let err2 = short
            .get_json("win11-22", closed_port, "/health", 500)
            .await
            .unwrap_err();
        assert!(err2.contains("cooling"), "unexpected: {err2}");
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(!short.is_cooling("win11-22"));
    }

    // ---------------- checkpoint manager ----------------

    #[tokio::test]
    async fn checkpoint_name_validation_and_busy_lock() {
        let mgr = DesktopCheckpointManager::new();
        for valid in ["a", "golden-1", "2026.12.31_v1", &"x".repeat(64)] {
            assert!(
                DesktopCheckpointManager::validate_checkpoint_name(valid).is_ok(),
                "should accept {valid}"
            );
        }
        for invalid in ["", " ", "bad name", "a/b", "..", ".", "a!b", &"x".repeat(65), "a\nb"] {
            let err = DesktopCheckpointManager::validate_checkpoint_name(invalid).unwrap_err();
            assert_eq!(err.status, 400, "for {invalid:?}");
            assert_eq!(err.code, "invalid_checkpoint_name");
        }

        let dir = temp_test_dir("cp-lock");
        let inst = dir.join("instances/vm-21");
        std::fs::create_dir_all(&inst).unwrap();
        std::fs::write(inst.join("disk.qcow2"), vec![7u8; 128]).unwrap();
        // hold slot lock manually to simulate concurrent checkpoint
        let guard = mgr.acquire_slot("win11-21").unwrap();
        let err = mgr
            .save(&dir, 21, "win11-21", "windows", None, "cp1")
            .await
            .unwrap_err();
        assert_eq!(err.status, 409);
        assert_eq!(err.code, "checkpoint_busy");
        // other slots are independent
        let g2 = mgr.acquire_slot("win11-22").unwrap();
        drop(g2);
        drop(guard);
        // lock released after guard drop -> save works
        let res = mgr
            .save(&dir, 21, "win11-21", "windows", None, "cp1")
            .await
            .unwrap();
        assert_eq!(res["qmp_frozen"], false);
        assert_eq!(res["bytes"], 128);
        // invalid name rejected
        let err = mgr
            .save(&dir, 21, "win11-21", "windows", None, "bad name")
            .await
            .unwrap_err();
        assert_eq!(err.status, 400);
        assert_eq!(err.code, "invalid_checkpoint_name");
        // lock released even when save fails (missing source)
        let err = mgr
            .save(&dir, 99, "win11-99", "windows", None, "cp1")
            .await
            .unwrap_err();
        assert_eq!(err.status, 404);
        let g3 = mgr.acquire_slot("win11-99").unwrap();
        drop(g3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn checkpoint_save_qmp_freeze_list_delete() {
        let dir = temp_test_dir("cp-roundtrip");
        let inst = dir.join("instances/vm-21");
        std::fs::create_dir_all(&inst).unwrap();
        std::fs::write(inst.join("disk.qcow2"), vec![1u8; 1024]).unwrap();
        std::fs::write(inst.join("vars.fd"), b"varsdata").unwrap();

        let sock = dir.join("qmp.sock");
        let log = Arc::new(StdMutex::new(Vec::new()));
        let server = spawn_mock_qmp(sock.clone(), 1, None, log.clone()).await;
        let qmp = PersistentQmpClient::new(&sock);
        let mgr = DesktopCheckpointManager::new();

        let res = mgr
            .save(&dir, 21, "win11-21", "windows", Some(&qmp), "golden-v1")
            .await
            .unwrap();
        assert_eq!(res["ok"], true);
        assert_eq!(res["qmp_frozen"], true);
        assert_eq!(res["bytes"], 1024);
        let cp_dir = inst.join("checkpoints/golden-v1");
        assert_eq!(std::fs::read(cp_dir.join("disk.qcow2")).unwrap(), vec![1u8; 1024]);
        assert_eq!(std::fs::read(cp_dir.join("vars.fd")).unwrap(), b"varsdata");
        let meta: Value =
            serde_json::from_str(&std::fs::read_to_string(cp_dir.join("meta.json")).unwrap())
                .unwrap();
        assert_eq!(meta["qmp_frozen"], true);
        assert_eq!(meta["bytes"], 1024);
        assert_eq!(meta["slot"], "win11-21");
        assert!(meta["created_at"].as_str().is_some());
        let cmds = log.lock().unwrap().clone();
        assert_eq!(cmds, vec!["stop", "cont"]);

        // second checkpoint without qmp
        let res2 = mgr
            .save(&dir, 21, "win11-21", "windows", None, "alpha")
            .await
            .unwrap();
        assert_eq!(res2["qmp_frozen"], false);

        let list = mgr.list(&dir, 21).unwrap();
        let names: Vec<&str> = list.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, vec!["alpha", "golden-v1"]);
        assert_eq!(list[0].bytes, 1024);
        assert_eq!(list[0].qmp_frozen, false);
        assert!(list[0].created_at.is_some());
        assert_eq!(list[1].qmp_frozen, true);

        let del = mgr.delete(&dir, 21, "golden-v1").await.unwrap();
        assert_eq!(del["deleted"], true);
        assert!(!cp_dir.exists());
        let del2 = mgr.delete(&dir, 21, "golden-v1").await.unwrap();
        assert_eq!(del2["deleted"], false);
        let bad = mgr.delete(&dir, 21, "../escape").await.unwrap_err();
        assert_eq!(bad.status, 400);
        assert_eq!(bad.code, "invalid_checkpoint_name");
        let list2 = mgr.list(&dir, 21).unwrap();
        assert_eq!(list2.len(), 1);
        assert_eq!(list2[0].name, "alpha");
        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn checkpoint_save_calls_cont_on_copy_error() {
        let dir = temp_test_dir("cp-error");
        let inst = dir.join("instances/vm-21");
        std::fs::create_dir_all(&inst).unwrap();
        std::fs::write(inst.join("disk.qcow2"), vec![2u8; 64]).unwrap();
        // pre-create destination disk.qcow2 as a directory so atomic rename fails
        let cp_dir = inst.join("checkpoints/cp-err");
        std::fs::create_dir_all(cp_dir.join("disk.qcow2")).unwrap();
        let sock = dir.join("qmp.sock");
        let log = Arc::new(StdMutex::new(Vec::new()));
        let server = spawn_mock_qmp(sock.clone(), 1, None, log.clone()).await;
        let qmp = PersistentQmpClient::new(&sock);
        let mgr = DesktopCheckpointManager::new();
        let err = mgr
            .save(&dir, 21, "win11-21", "windows", Some(&qmp), "cp-err")
            .await
            .unwrap_err();
        assert_eq!(err.status, 500);
        let cmds = log.lock().unwrap().clone();
        assert_eq!(cmds, vec!["stop", "cont"], "cont must run even when copy fails");
        // lock released after error
        let g = mgr.acquire_slot("win11-21").unwrap();
        drop(g);
        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn checkpoint_restore_missing_and_invalid() {
        let dir = temp_test_dir("cp-restore");
        std::fs::create_dir_all(dir.join("instances/vm-21")).unwrap();
        let mgr = DesktopCheckpointManager::new();
        let err = mgr
            .restore(
                &dir,
                21,
                "win11-21",
                "windows",
                "nope",
                "vm-pool@21.service",
                17721,
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(err.status, 404);
        assert_eq!(err.code, "checkpoint_not_found");
        let err = mgr
            .restore(
                &dir,
                21,
                "win11-21",
                "windows",
                "bad name",
                "vm-pool@21.service",
                17721,
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(err.status, 400);
        assert_eq!(err.code, "invalid_checkpoint_name");
        // lock released
        let g = mgr.acquire_slot("win11-21").unwrap();
        drop(g);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---------------- host helpers ----------------

    #[tokio::test]
    async fn ssh_exec_validates_arguments() {
        assert!(ssh_exec(0, "tiger", "", "true", 1000)
            .await
            .unwrap_err()
            .contains("invalid SSH port"));
        assert!(ssh_exec(22, "bad user", "", "true", 1000)
            .await
            .unwrap_err()
            .contains("invalid SSH user"));
        assert!(ssh_exec(22, "tiger", "", "", 1000)
            .await
            .unwrap_err()
            .contains("requires command"));
    }

    #[test]
    fn probe_desktop_host_shape() {
        let dir = temp_test_dir("probe");
        let v = probe_desktop_host(&dir);
        assert_eq!(v["os"], std::env::consts::OS);
        assert!(v["kvm_rw"].is_boolean());
        assert!(v["goldens"]["win11"].is_null());
        std::fs::create_dir_all(dir.join("images")).unwrap();
        std::fs::write(dir.join("images/win11-24h2-golden.qcow2"), b"x").unwrap();
        let v2 = probe_desktop_host(&dir);
        assert!(v2["goldens"]["win11"]
            .as_str()
            .unwrap()
            .ends_with("win11-24h2-golden.qcow2"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
