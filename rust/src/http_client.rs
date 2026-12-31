#![allow(dead_code)]

use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::Mutex;

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(&name.to_ascii_lowercase()).map(|s| s.as_str())
    }
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
    pub fn json(&self) -> Result<Value, String> {
        serde_json::from_slice(&self.body).map_err(|e| format!("invalid json: {e}"))
    }
}

pub fn parse_http_url(url: &str) -> Result<(String, u16, String), String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| format!("only http:// supported, got: {url}"))?;
    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let end = stripped.find(']').ok_or_else(|| format!("bad ipv6 url: {url}"))?;
        let h = stripped[..end].to_string();
        let after = &stripped[end + 1..];
        let p = if let Some(ps) = after.strip_prefix(':') {
            ps.parse::<u16>().map_err(|_| format!("bad port: {url}"))?
        } else {
            80
        };
        (h, p)
    } else if let Some(colon) = authority.rfind(':') {
        let h = authority[..colon].to_string();
        let p = authority[colon + 1..].parse::<u16>().map_err(|_| format!("bad port: {url}"))?;
        (h, p)
    } else {
        (authority.to_string(), 80)
    };
    Ok((host, port, path_and_query.to_string()))
}

async fn write_and_read_once(
    stream: &mut TcpStream,
    method: &str,
    host_hdr: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    keep_alive: bool,
) -> Result<(HttpResponse, bool), String> {
    let mut req = String::with_capacity(256);
    req.push_str(method);
    req.push(' ');
    req.push_str(path);
    req.push_str(" HTTP/1.1\r\nHost: ");
    req.push_str(host_hdr);
    req.push_str("\r\nConnection: ");
    req.push_str(if keep_alive { "keep-alive" } else { "close" });
    req.push_str("\r\n");
    let mut has_cl = false;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("content-length") {
            has_cl = true;
        }
        req.push_str(k);
        req.push_str(": ");
        req.push_str(v);
        req.push_str("\r\n");
    }
    if let Some(b) = body {
        if !has_cl {
            req.push_str(&format!("Content-Length: {}\r\n", b.len()));
        }
    } else if matches!(method, "POST" | "PUT" | "PATCH") && !has_cl {
        req.push_str("Content-Length: 0\r\n");
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes()).await.map_err(|e| format!("write req: {e}"))?;
    if let Some(b) = body {
        if !b.is_empty() {
            stream.write_all(b).await.map_err(|e| format!("write body: {e}"))?;
        }
    }
    stream.flush().await.map_err(|e| format!("flush: {e}"))?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    let n = reader.read_line(&mut status_line).await.map_err(|e| format!("read status: {e}"))?;
    if n == 0 {
        return Err("connection closed before status line".into());
    }
    let mut parts = status_line.split_whitespace();
    let _ver = parts.next().unwrap_or("");
    let status = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("malformed status line: {}", status_line.trim()))?;

    let mut resp_headers = HashMap::new();
    loop {
        let mut line = String::new();
        let m = reader.read_line(&mut line).await.map_err(|e| format!("read header: {e}"))?;
        if m == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some(colon) = line.find(':') {
            let k = line[..colon].trim().to_ascii_lowercase();
            let v = line[colon + 1..].trim().to_string();
            resp_headers.insert(k, v);
        }
    }

    let is_chunked = resp_headers
        .get("transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);
    let server_close = resp_headers
        .get("connection")
        .map(|v| v.to_ascii_lowercase().contains("close"))
        .unwrap_or(false);

    let mut resp_body = Vec::new();
    let reusable;
    if method == "HEAD" || status == 204 || status == 304 {
        reusable = keep_alive && !server_close;
    } else if is_chunked {
        loop {
            let mut sz_line = String::new();
            let m = reader.read_line(&mut sz_line).await.map_err(|e| format!("read chunk size: {e}"))?;
            if m == 0 {
                break;
            }
            let sz_hex = sz_line.split(';').next().unwrap_or("").trim();
            let sz = usize::from_str_radix(sz_hex, 16)
                .map_err(|_| format!("invalid chunk size: {sz_hex}"))?;
            if sz == 0 {
                // consume trailing CRLF / trailers
                loop {
                    let mut tl = String::new();
                    let k = reader.read_line(&mut tl).await.unwrap_or(0);
                    if k == 0 || tl == "\r\n" || tl == "\n" {
                        break;
                    }
                }
                break;
            }
            let start = resp_body.len();
            resp_body.resize(start + sz, 0);
            reader.read_exact(&mut resp_body[start..]).await.map_err(|e| format!("read chunk data: {e}"))?;
            let mut crlf = [0u8; 2];
            let _ = reader.read_exact(&mut crlf).await;
        }
        reusable = keep_alive && !server_close;
    } else if let Some(cl_s) = resp_headers.get("content-length") {
        let cl = cl_s.parse::<usize>().map_err(|_| format!("bad content-length: {cl_s}"))?;
        resp_body.resize(cl, 0);
        if cl > 0 {
            reader.read_exact(&mut resp_body).await.map_err(|e| format!("read body: {e}"))?;
        }
        reusable = keep_alive && !server_close;
    } else {
        reader.read_to_end(&mut resp_body).await.map_err(|e| format!("read eof body: {e}"))?;
        reusable = false;
    }

    Ok((HttpResponse { status, headers: resp_headers, body: resp_body }, reusable))
}

/// Persistent HTTP/1.1 Keep-Alive client pool keyed by `host:port`.
#[derive(Default, Clone)]
pub struct HttpPool {
    conns: Arc<Mutex<HashMap<String, Vec<TcpStream>>>>,
}

impl HttpPool {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn request(
        &self,
        method: &str,
        url: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
        timeout_ms: u64,
    ) -> Result<HttpResponse, String> {
        let (host, port, path) = parse_http_url(url)?;
        let key = format!("{host}:{port}");
        let host_hdr = if port == 80 { host.clone() } else { key.clone() };
        let dur = Duration::from_millis(timeout_ms.max(200));

        // Try one pooled connection first if available
        let pooled = {
            let mut map = self.conns.lock().await;
            map.get_mut(&key).and_then(|v| v.pop())
        };
        if let Some(mut stream) = pooled {
            if let Ok(Ok((resp, reusable))) =
                tokio::time::timeout(dur, write_and_read_once(&mut stream, method, &host_hdr, &path, headers, body, true)).await
            {
                if reusable {
                    let mut map = self.conns.lock().await;
                    let entry = map.entry(key).or_default();
                    if entry.len() < 8 {
                        entry.push(stream);
                    }
                }
                return Ok(resp);
            }
        }

        // Fresh TCP connect
        let mut stream = tokio::time::timeout(dur, TcpStream::connect((host.as_str(), port)))
            .await
            .map_err(|_| format!("connect timeout {key}"))?
            .map_err(|e| format!("connect {key}: {e}"))?;
        let _ = stream.set_nodelay(true);

        let (resp, reusable) = tokio::time::timeout(
            dur,
            write_and_read_once(&mut stream, method, &host_hdr, &path, headers, body, true),
        )
        .await
        .map_err(|_| format!("request timeout {method} {url}"))??;

        if reusable {
            let mut map = self.conns.lock().await;
            let entry = map.entry(key).or_default();
            if entry.len() < 8 {
                entry.push(stream);
            }
        }
        Ok(resp)
    }

    pub async fn get_json(&self, url: &str, headers: &[(&str, &str)], timeout_ms: u64) -> Result<(u16, Value), String> {
        let r = self.request("GET", url, headers, None, timeout_ms).await?;
        let v = r.json().unwrap_or_else(|_| serde_json::json!({ "ok": r.status < 400, "raw": r.text() }));
        Ok((r.status, v))
    }

    pub async fn post_json(&self, url: &str, headers: &[(&str, &str)], payload: &Value, timeout_ms: u64) -> Result<(u16, Value), String> {
        let raw = serde_json::to_vec(payload).map_err(|e| format!("encode json: {e}"))?;
        let mut hdrs: Vec<(&str, &str)> = Vec::with_capacity(headers.len() + 1);
        hdrs.push(("Content-Type", "application/json"));
        hdrs.extend_from_slice(headers);
        let r = self.request("POST", url, &hdrs, Some(&raw), timeout_ms).await?;
        let v = r.json().unwrap_or_else(|_| serde_json::json!({ "ok": r.status < 400, "raw": r.text() }));
        Ok((r.status, v))
    }
}

pub async fn http_request(
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    timeout_ms: u64,
) -> Result<HttpResponse, String> {
    let (host, port, path) = parse_http_url(url)?;
    let host_hdr = if port == 80 { host.clone() } else { format!("{host}:{port}") };
    let dur = Duration::from_millis(timeout_ms.max(200));
    let mut stream = tokio::time::timeout(dur, TcpStream::connect((host.as_str(), port)))
        .await
        .map_err(|_| format!("connect timeout {host}:{port}"))?
        .map_err(|e| format!("connect {host}:{port}: {e}"))?;
    let _ = stream.set_nodelay(true);
    let (resp, _) = tokio::time::timeout(
        dur,
        write_and_read_once(&mut stream, method, &host_hdr, &path, headers, body, false),
    )
    .await
    .map_err(|_| format!("request timeout {method} {url}"))??;
    Ok(resp)
}
