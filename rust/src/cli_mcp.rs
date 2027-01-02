use crate::http_client::HttpPool;
use crate::proc_monitor::format_fleet_table;
use crate::types::{self, FleetStatusReport};
use base64::Engine as _;
use regex::Regex;
use serde_json::{json, Map, Value};
use std::env;
use std::fs;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

pub const ROOT_HELP: &str = r#"Usage: mobile-sandbox <command> [options]

Top-level commands:
  init [--dir D --out F]  Auto-detect local KVM/ADB/QEMU/macOS hosts and generate a clean fleet.json
  doctor                  Probe all 5 platforms (KVM, QEMU/OVMF/swtpm, ADB, x86Sim Hubs, desktop goldens)
  vm <subcommand> ...     Unified 5-platform VM & simulator CLI (Android / iOS / macOS / Win11 / Linux)
  serve [--host H --port P] Start multi-platform HTTP gateway + live /ui Web Console (default 127.0.0.1:8796)
  mcp                     Start stdio JSON-RPC 2.0 MCP server (default core 3 tools; MOBILE_SANDBOX_MCP_PROFILE=android|full)

Run `mobile-sandbox vm --help` for the complete 5-platform semantic CLI reference."#;

pub const VM_HELP: &str = r#"Usage: mobile-sandbox vm <subcommand> [args] [global options]

Global options (valid on any vm subcommand):
  --gateway <URL>         Gateway base URL (default: $MOBILE_SANDBOX_URL or http://127.0.0.1:8796; alias --url except on launch)
  --owner <WHO>           Lease owner identity sent as X-Sandbox-Owner (default: $MOBILE_SANDBOX_OWNER)
  --direct                Node CLI only (`node src/cli.mjs vm --direct ...`); Rust binary requires gateway
  --json                  Output raw JSON on status (or pass JSON payload on action/batch)

Fleet & Leases:
  vm status [--fresh] [--json]
  vm capabilities [slot]
  vm claim <slot> --by <who> [--purpose <desc>] [--ttl <min>] [--force]
  vm release <slot> [--by <who>] [--force]

Observation & Capture:
  vm screenshot <slot> [--out <file>] [--format png|jpeg|rgb888] [--width W] [--height H] [--fresh] [--settle] [--som] [--source auto|vnc|qmp]
  vm snapshot <slot> [--max N] [--ocr] [--compact|--full] [--diff] [--table]
  vm foreground <slot>                       (alias: fg)
  vm logs <slot> [--lines N] [--filter STR] [--bundle ID]
  vm processes <slot> [--lines N] [--filter STR] (alias: ps)
  vm apps <slot> [--scope all|third-party|system] [--filter STR] [--lines N]
  vm network <slot> [--lines N] [--filter STR]

Semantic & Coordinate Input (all 5 platforms):
  vm tap <slot> <target | X Y> [--norm] [--after none|diff|full] [--observe none|diff|full] [--settle-ms MS]
  vm click <slot> <target | X Y> [--norm] [--double] [--right] [--button left|right|middle] [--after none|diff|full] [--observe none|diff|full] [--settle-ms MS]
  vm double-click <slot> <target | X Y>      (alias: double_click)
  vm right-click <slot> <target | X Y>       (alias: right_click)
  vm drag <slot> <x1> <y1> <x2> <y2> [--steps N] [--button left|right|middle]
  vm swipe <slot> <up|down|left|right | x1 y1 x2 y2> [--steps N]
  vm scroll <slot> <up|down|left|right> [--amount N] [--x X --y Y]
  vm type <slot> <text...>
  vm key <slot> <key>
  vm hotkey <slot> <combo>
  vm button <slot> <home|back|recent|power>
  vm launch <slot> <app|pkg|bundle|url> [--url U] [--app A] [--bundle B] [--package P] [-- <args...>]
  vm clipboard <slot> [get | set <text...>]
  vm location <slot> <lat> <lon>

Files, Checkpoints, Verification, Recording & Exec:
  vm push <slot> <local_file> <remote_path>
  vm pull <slot> <remote_path> [local_file]
  vm checkpoint <slot> <list | save <name> | restore <name> [--no-wait] | delete <name>>
  vm baseline <slot>
  vm verify <slot> [--foreground STR] [--ui STR]... [--forbid STR]... [--clipboard STR] [--before-hash HEX] [--allow-crash]
  vm env <reset|step|observe|batch|trajectory|stats> [--slot SLOT] [--json '<payload>']
  vm record <slot> <start [--out FILE] [--fps N] [--max-secs S] | stop | status>
  vm exec <slot> [--] <command...>
  vm action <slot> --json '<payload>'
  vm batch --json '<ops-array>'"#;

fn num_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^-?\d+(?:\.\d+)?$").unwrap())
}

fn vm_slot_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-z0-9][a-z0-9_-]{1,40}$").unwrap())
}

fn is_num(s: &str) -> bool {
    num_re().is_match(s)
}

fn to_f64(s: &str) -> f64 {
    s.parse::<f64>().unwrap_or(0.0)
}

fn flag_num(flags: &std::collections::HashMap<String, Value>, key: &str) -> Option<f64> {
    flags.get(key).map(|v| match v {
        Value::String(s) => to_f64(s),
        Value::Number(n) => n.as_f64().unwrap_or(0.0),
        _ => 0.0,
    })
}

fn flag_str<'a>(flags: &'a std::collections::HashMap<String, Value>, key: &str) -> Option<&'a str> {
    flags.get(key).and_then(|v| v.as_str())
}

fn flag_bool(flags: &std::collections::HashMap<String, Value>, key: &str) -> bool {
    flags.get(key).map(|v| v.as_bool().unwrap_or(false)).unwrap_or(false)
}

fn insert_if<'a>(map: &mut Map<String, Value>, key: &str, v: Option<&'a Value>) {
    if let Some(val) = v {
        if !val.is_null() {
            map.insert(key.to_string(), val.clone());
        }
    }
}

fn trim_trailing_slash(s: &str) -> String {
    s.trim_end_matches('/').to_string()
}

pub fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.as_bytes() {
        let c = *b as char;
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '~') {
            out.push(c);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmTransport {
    pub url: String,
    pub owner: String,
    pub token: String,
    pub direct: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ScreenshotOpts {
    pub format: String,
    pub width: f64,
    pub height: f64,
    pub fresh: bool,
    pub settle: bool,
    pub som: bool,
    pub source: String,
}

#[derive(Debug, Clone, PartialEq)]
pub enum VmKind {
    Help,
    Status { fresh: bool, json: bool },
    Capabilities { slot: String },
    Claim { body: Value },
    Release { body: Value },
    Screenshot { slot: String, out: String, opts: ScreenshotOpts },
    Batch { ops: Value },
    Env { env_sub: String, slot: String, body: Value },
    Action { slot: String, payload: Value, table: bool },
}

#[derive(Debug, Clone, PartialEq)]
pub struct VmCommand {
    pub kind: VmKind,
    pub transport: VmTransport,
}

struct Tokenized {
    flags: std::collections::HashMap<String, Value>,
    multi: std::collections::HashMap<String, Vec<String>>,
    positional: Vec<String>,
    extra: Vec<String>,
}

fn tokenize_vm_args(raw: &[String], value_flags: &[&str]) -> Result<Tokenized, String> {
    let bool_flags: std::collections::HashSet<&str> = [
        "json", "fresh", "settle", "som", "norm", "direct", "force", "double", "right",
        "ocr", "compact", "full", "diff", "table", "allow-crash", "no-crash", "no-wait",
        "replace", "no-replace", "help", "h",
    ].into_iter().collect();
    let multi_flags: std::collections::HashSet<&str> = ["ui", "forbid"].into_iter().collect();
    let value_set: std::collections::HashSet<&str> = value_flags.iter().copied().collect();

    let mut flags = std::collections::HashMap::new();
    let mut multi: std::collections::HashMap<String, Vec<String>> = [
        ("ui".to_string(), Vec::new()),
        ("forbid".to_string(), Vec::new()),
    ].into_iter().collect();
    let mut positional = Vec::new();
    let mut extra = Vec::new();

    let mut i = 0;
    while i < raw.len() {
        let tok = &raw[i];
        if tok == "--" {
            extra = raw[i + 1..].to_vec();
            break;
        }
        if tok == "-h" || tok == "--help" {
            flags.insert("help".into(), Value::Bool(true));
            i += 1;
            continue;
        }
        if tok.starts_with("--") && tok.len() > 2 {
            if let Some(eq) = tok.find('=') {
                if eq > 2 {
                    let k = tok[2..eq].to_string();
                    let v = tok[eq + 1..].to_string();
                    if multi_flags.contains(k.as_str()) {
                        multi.entry(k).or_default().push(v);
                    } else {
                        flags.insert(k, Value::String(v));
                    }
                    i += 1;
                    continue;
                }
            }
            let k = tok[2..].to_string();
            if bool_flags.contains(k.as_str()) && !value_set.contains(k.as_str()) {
                flags.insert(k, Value::Bool(true));
                i += 1;
                continue;
            }
            if i + 1 >= raw.len() {
                return Err(format!("flag --{k} requires a value"));
            }
            let v = raw[i + 1].clone();
            if multi_flags.contains(k.as_str()) {
                multi.entry(k).or_default().push(v);
            } else {
                flags.insert(k, Value::String(v));
            }
            i += 2;
            continue;
        }
        positional.push(tok.clone());
        i += 1;
    }
    Ok(Tokenized { flags, multi, positional, extra })
}

fn require_slot(slot: Option<&String>, sub: &str) -> Result<String, String> {
    let s = slot.map(|s| s.trim()).unwrap_or("");
    if s.is_empty() {
        return Err(format!("vm {sub} requires <slot>"));
    }
    Ok(s.to_string())
}

fn parse_target_or_coords(
    pos: &[String],
    flags: &std::collections::HashMap<String, Value>,
    sub: &str,
) -> Result<Value, String> {
    if flags.contains_key("x") || flags.contains_key("y") {
        let xs = flag_str(flags, "x").unwrap_or("");
        let ys = flag_str(flags, "y").unwrap_or("");
        if !is_num(xs) || !is_num(ys) {
            return Err(format!("vm {sub}: --x and --y must be numbers"));
        }
        return Ok(json!({"x": to_f64(xs), "y": to_f64(ys)}));
    }
    if let Some(t) = flags.get("target").and_then(|v| v.as_str()) {
        let t = t.trim();
        if t.is_empty() {
            return Err(format!("vm {sub}: --target cannot be empty"));
        }
        return Ok(json!({"target": t}));
    }
    if pos.len() == 2 && is_num(&pos[0]) && is_num(&pos[1]) {
        return Ok(json!({"x": to_f64(&pos[0]), "y": to_f64(&pos[1])}));
    }
    if !pos.is_empty() {
        return Ok(json!({"target": pos.join(" ").trim()}));
    }
    Err(format!("vm {sub} requires <target> or <x> <y>"))
}

/// Pure parser matching `parseVmCliArgs` in `src/cli.mjs`.
pub fn parse_vm_args(raw_args: &[String]) -> Result<VmCommand, String> {
    parse_vm_args_in(raw_args, &env::current_dir().unwrap_or_else(|_| PathBuf::from(".")))
}

pub fn parse_vm_args_in(raw_args: &[String], cwd: &Path) -> Result<VmCommand, String> {
    let sub_raw = raw_args.first().map(|s| s.as_str()).unwrap_or("status");
    if matches!(sub_raw, "-h" | "--help" | "help") {
        return Ok(VmCommand {
            kind: VmKind::Help,
            transport: VmTransport { url: String::new(), owner: String::new(), token: String::new(), direct: false },
        });
    }
    let sub = sub_raw.to_lowercase();
    let value_flags: &[&str] = match sub.as_str() {
        "action" | "batch" | "env" => &["json"],
        _ => &[],
    };
    let tok = tokenize_vm_args(raw_args.get(1..).unwrap_or(&[]), value_flags)?;
    if flag_bool(&tok.flags, "help") {
        return Ok(VmCommand {
            kind: VmKind::Help,
            transport: VmTransport { url: String::new(), owner: String::new(), token: String::new(), direct: false },
        });
    }

    let gw = flag_str(&tok.flags, "gateway")
        .map(String::from)
        .or_else(|| if sub != "launch" { flag_str(&tok.flags, "url").map(String::from) } else { None })
        .or_else(|| env::var("MOBILE_SANDBOX_URL").ok())
        .unwrap_or_else(|| "http://127.0.0.1:8796".into());
    let owner = flag_str(&tok.flags, "owner")
        .or_else(|| flag_str(&tok.flags, "by"))
        .map(String::from)
        .or_else(|| env::var("MOBILE_SANDBOX_OWNER").ok())
        .unwrap_or_default()
        .trim()
        .to_string();
    let token = flag_str(&tok.flags, "token")
        .map(String::from)
        .or_else(|| env::var("MOBILE_SANDBOX_TOKEN").ok())
        .unwrap_or_default();
    let transport = VmTransport {
        url: trim_trailing_slash(&gw),
        owner,
        token,
        direct: flag_bool(&tok.flags, "direct"),
    };

    let kind = match sub.as_str() {
        "status" | "--json" => VmKind::Status {
            fresh: flag_bool(&tok.flags, "fresh"),
            json: sub == "--json" || flag_bool(&tok.flags, "json"),
        },
        "capabilities" | "caps" => VmKind::Capabilities {
            slot: tok.positional.first().map(|s| s.trim()).unwrap_or("").to_string(),
        },
        "claim" => {
            let slot = require_slot(tok.positional.first(), "claim")?;
            let by = flag_str(&tok.flags, "by").unwrap_or("").trim();
            if by.is_empty() {
                return Err("vm claim requires --by <owner>".into());
            }
            let purpose = flag_str(&tok.flags, "purpose").unwrap_or("testing");
            let ttl = flag_num(&tok.flags, "ttl").unwrap_or(120.0);
            VmKind::Claim {
                body: json!({"slot": slot, "by": by, "purpose": purpose, "ttlMin": ttl, "force": flag_bool(&tok.flags, "force")}),
            }
        }
        "release" => {
            let slot = require_slot(tok.positional.first(), "release")?;
            let by = flag_str(&tok.flags, "by")
                .or_else(|| flag_str(&tok.flags, "owner"))
                .map(String::from)
                .or_else(|| env::var("MOBILE_SANDBOX_OWNER").ok())
                .unwrap_or_default()
                .trim()
                .to_string();
            let mut body = Map::new();
            body.insert("slot".into(), json!(slot));
            if !by.is_empty() { body.insert("by".into(), json!(by)); }
            if flag_bool(&tok.flags, "force") { body.insert("force".into(), json!(true)); }
            VmKind::Release { body: Value::Object(body) }
        }
        "screenshot" | "frame" => {
            let slot = require_slot(tok.positional.first(), &sub)?;
            let out = flag_str(&tok.flags, "out").map(|p| abs_path(cwd, p)).unwrap_or_default();
            VmKind::Screenshot {
                slot,
                out,
                opts: ScreenshotOpts {
                    format: flag_str(&tok.flags, "format").unwrap_or("png").to_lowercase(),
                    width: flag_num(&tok.flags, "width").unwrap_or(0.0),
                    height: flag_num(&tok.flags, "height").unwrap_or(0.0),
                    fresh: flag_bool(&tok.flags, "fresh"),
                    settle: flag_bool(&tok.flags, "settle"),
                    som: flag_bool(&tok.flags, "som"),
                    source: flag_str(&tok.flags, "source").unwrap_or("auto").to_lowercase(),
                },
            }
        }
        "batch" => {
            let raw_json = flag_str(&tok.flags, "json").map(String::from).or_else(|| tok.positional.first().cloned());
            let raw_json = raw_json.ok_or_else(|| "vm batch requires --json '<ops-array>'".to_string())?;
            let parsed: Value = serde_json::from_str(&raw_json).map_err(|e| format!("invalid batch JSON: {e}"))?;
            let ops = if let Some(arr) = parsed.as_array() {
                Value::Array(arr.clone())
            } else {
                parsed.get("ops").cloned().unwrap_or(Value::Null)
            };
            if !ops.as_array().map(|a| !a.is_empty()).unwrap_or(false) {
                return Err("vm batch requires a non-empty ops array".into());
            }
            VmKind::Batch { ops }
        }
        "env" => {
            let env_sub = tok.positional.first().map(|s| s.to_lowercase()).unwrap_or_else(|| "stats".into());
            if !matches!(env_sub.as_str(), "reset" | "step" | "observe" | "batch" | "trajectory" | "stats") {
                return Err(format!("invalid vm env subcommand: {env_sub}"));
            }
            let mut body: Map<String, Value> = match flag_str(&tok.flags, "json") {
                Some(s) => serde_json::from_str::<Value>(s)
                    .ok()
                    .and_then(|v| v.as_object().cloned())
                    .unwrap_or_default(),
                None => Map::new(),
            };
            let env_slot = flag_str(&tok.flags, "slot")
                .map(String::from)
                .or_else(|| tok.positional.get(1).cloned())
                .or_else(|| body.get("slot").and_then(|v| v.as_str()).map(String::from))
                .unwrap_or_default()
                .trim()
                .to_string();
            if !env_slot.is_empty() {
                body.insert("slot".into(), json!(env_slot));
            }
            VmKind::Env { env_sub, slot: env_slot, body: Value::Object(body) }
        }
        _ => {
            let slot = require_slot(tok.positional.first(), &sub)?;
            let rest: Vec<String> = tok.positional[1..].to_vec();
            let mut common = Map::new();
            if flag_bool(&tok.flags, "norm") {
                common.insert("coord_space".into(), json!("norm1000"));
            } else if let Some(cs) = flag_str(&tok.flags, "coord-space") {
                common.insert("coord_space".into(), json!(cs));
            }
            if let Some(ob) = flag_str(&tok.flags, "observe") {
                common.insert("observe".into(), json!(ob));
            }
            if let Some(ms) = flag_num(&tok.flags, "settle-ms") {
                common.insert("settle_ms".into(), json!(ms));
            }
            let merge_common = |base: &mut Map<String, Value>| {
                for (k, v) in &common { base.insert(k.clone(), v.clone()); }
            };

            let action_payload: (Value, bool) = match sub.as_str() {
                "action" => {
                    let raw_json = flag_str(&tok.flags, "json").map(String::from).or_else(|| rest.first().cloned()).unwrap_or_else(|| "{}".into());
                    let body: Value = serde_json::from_str(&raw_json).map_err(|e| format!("invalid action JSON: {e}"))?;
                    if body.get("action").is_none() || body["action"].is_null() {
                        return Err("vm action requires --json '{\"action\":...}'".into());
                    }
                    (body, false)
                }
                "snapshot" => {
                    let mut m = Map::new();
                    m.insert("action".into(), json!("snapshot"));
                    if let Some(mx) = flag_num(&tok.flags, "max") { m.insert("max".into(), json!(mx)); }
                    if flag_bool(&tok.flags, "ocr") { m.insert("ocr".into(), json!(true)); }
                    if flag_bool(&tok.flags, "full") { m.insert("compact".into(), json!(false)); }
                    else if flag_bool(&tok.flags, "compact") { m.insert("compact".into(), json!(true)); }
                    if flag_bool(&tok.flags, "diff") { m.insert("diff".into(), json!(true)); }
                    (Value::Object(m), flag_bool(&tok.flags, "table"))
                }
                "foreground" | "fg" => (json!({"action": "foreground"}), false),
                "tap" => {
                    let mut loc = match parse_target_or_coords(&rest, &tok.flags, &sub)? { Value::Object(m) => m, _ => Map::new() };
                    merge_common(&mut loc);
                    if let Some(a) = flag_str(&tok.flags, "after") { loc.insert("after".into(), json!(a)); }
                    loc.insert("action".into(), json!("tap"));
                    (Value::Object(loc), false)
                }
                "click" | "double-click" | "double_click" | "right-click" | "right_click" => {
                    let action = if matches!(sub.as_str(), "double-click" | "double_click") || flag_bool(&tok.flags, "double") { "double_click" }
                        else if matches!(sub.as_str(), "right-click" | "right_click") || flag_bool(&tok.flags, "right") { "right_click" }
                        else { "click" };
                    let mut loc = match parse_target_or_coords(&rest, &tok.flags, &sub)? { Value::Object(m) => m, _ => Map::new() };
                    merge_common(&mut loc);
                    if let Some(b) = flag_str(&tok.flags, "button") { loc.insert("button".into(), json!(b)); }
                    if let Some(w) = flag_num(&tok.flags, "width") { loc.insert("width".into(), json!(w)); }
                    if let Some(h) = flag_num(&tok.flags, "height") { loc.insert("height".into(), json!(h)); }
                    loc.insert("action".into(), json!(action));
                    (Value::Object(loc), false)
                }
                "drag" => {
                    if rest.len() < 4 || !rest[..4].iter().all(|s| is_num(s)) {
                        return Err("vm drag requires <slot> <x1> <y1> <x2> <y2>".into());
                    }
                    let mut m = Map::new();
                    merge_common(&mut m);
                    m.insert("action".into(), json!("drag"));
                    m.insert("x".into(), json!(to_f64(&rest[0])));
                    m.insert("y".into(), json!(to_f64(&rest[1])));
                    m.insert("x2".into(), json!(to_f64(&rest[2])));
                    m.insert("y2".into(), json!(to_f64(&rest[3])));
                    if let Some(s) = flag_num(&tok.flags, "steps") { m.insert("steps".into(), json!(s)); }
                    if let Some(b) = flag_str(&tok.flags, "button") { m.insert("button".into(), json!(b)); }
                    (Value::Object(m), false)
                }
                "swipe" => {
                    let mut m = Map::new();
                    merge_common(&mut m);
                    m.insert("action".into(), json!("swipe"));
                    if rest.len() >= 4 && rest[..4].iter().all(|s| is_num(s)) {
                        m.insert("x".into(), json!(to_f64(&rest[0])));
                        m.insert("y".into(), json!(to_f64(&rest[1])));
                        m.insert("x2".into(), json!(to_f64(&rest[2])));
                        m.insert("y2".into(), json!(to_f64(&rest[3])));
                    } else {
                        let dir = flag_str(&tok.flags, "direction").map(String::from).or_else(|| rest.first().cloned()).unwrap_or_else(|| "up".into()).to_lowercase();
                        m.insert("direction".into(), json!(dir));
                    }
                    if let Some(s) = flag_num(&tok.flags, "steps") { m.insert("steps".into(), json!(s)); }
                    (Value::Object(m), false)
                }
                "scroll" => {
                    let dir = flag_str(&tok.flags, "direction").map(String::from).or_else(|| rest.first().cloned()).unwrap_or_else(|| "down".into()).to_lowercase();
                    let mut m = Map::new();
                    merge_common(&mut m);
                    m.insert("action".into(), json!("scroll"));
                    m.insert("direction".into(), json!(dir));
                    if let Some(a) = flag_num(&tok.flags, "amount") { m.insert("amount".into(), json!(a)); }
                    if let Some(x) = flag_num(&tok.flags, "x") { m.insert("x".into(), json!(x)); }
                    if let Some(y) = flag_num(&tok.flags, "y") { m.insert("y".into(), json!(y)); }
                    (Value::Object(m), false)
                }
                "type" => {
                    let text = flag_str(&tok.flags, "text").map(String::from).unwrap_or_else(|| {
                        rest.iter().cloned().chain(tok.extra.iter().cloned()).collect::<Vec<_>>().join(" ")
                    });
                    if text.is_empty() { return Err("vm type requires <slot> <text>".into()); }
                    let mut m = Map::new();
                    merge_common(&mut m);
                    m.insert("action".into(), json!("type"));
                    m.insert("text".into(), json!(text));
                    (Value::Object(m), false)
                }
                "key" => {
                    let key = flag_str(&tok.flags, "key").map(String::from).or_else(|| rest.first().cloned()).unwrap_or_default().trim().to_string();
                    if key.is_empty() { return Err("vm key requires <slot> <key>".into()); }
                    let mut m = Map::new();
                    merge_common(&mut m);
                    m.insert("action".into(), json!("key"));
                    m.insert("key".into(), json!(key));
                    (Value::Object(m), false)
                }
                "hotkey" => {
                    let keys = flag_str(&tok.flags, "keys").map(String::from).unwrap_or_else(|| rest.join("+")).trim().to_string();
                    if keys.is_empty() { return Err("vm hotkey requires <slot> <combo>".into()); }
                    let mut m = Map::new();
                    merge_common(&mut m);
                    m.insert("action".into(), json!("hotkey"));
                    m.insert("keys".into(), json!(keys));
                    (Value::Object(m), false)
                }
                "button" => {
                    let name = flag_str(&tok.flags, "name").map(String::from).or_else(|| rest.first().cloned()).unwrap_or_else(|| "home".into()).trim().to_string();
                    let mut m = Map::new();
                    merge_common(&mut m);
                    m.insert("action".into(), json!("button"));
                    m.insert("name".into(), json!(name));
                    if let Some(ms) = flag_num(&tok.flags, "ms") { m.insert("ms".into(), json!(ms)); }
                    (Value::Object(m), false)
                }
                "launch" => {
                    let mut m = Map::new();
                    m.insert("action".into(), json!("launch"));
                    merge_common(&mut m);
                    if let Some(u) = flag_str(&tok.flags, "url") { m.insert("url".into(), json!(u)); }
                    if let Some(a) = flag_str(&tok.flags, "app") { m.insert("app".into(), json!(a)); }
                    if let Some(b) = flag_str(&tok.flags, "bundle") { m.insert("bundle_id".into(), json!(b)); }
                    if let Some(p) = flag_str(&tok.flags, "package") { m.insert("package".into(), json!(p)); }
                    let has_target = ["url", "app", "bundle_id", "package"].iter().any(|k| m.contains_key(*k));
                    if !has_target {
                        let target = rest.first().map(|s| s.trim()).unwrap_or("");
                        if target.is_empty() { return Err("vm launch requires <slot> <app|pkg|bundle|url>".into()); }
                        let lower = target.to_lowercase();
                        let slot_lower = slot.to_lowercase();
                        if lower.starts_with("http://") || lower.starts_with("https://") {
                            m.insert("url".into(), json!(target));
                        } else if slot_lower.starts_with("android-") || slot_lower.starts_with("ios-") {
                            m.insert("package".into(), json!(target));
                            m.insert("bundle_id".into(), json!(target));
                        } else {
                            m.insert("app".into(), json!(target));
                        }
                        let tail: Vec<String> = rest.iter().skip(1).cloned().chain(tok.extra.iter().cloned()).collect();
                        if !tail.is_empty() { m.insert("args".into(), json!(tail)); }
                    } else if !tok.extra.is_empty() {
                        m.insert("args".into(), json!(tok.extra));
                    }
                    (Value::Object(m), false)
                }
                "clipboard" => {
                    let mode = rest.first().map(|s| s.to_lowercase()).unwrap_or_else(|| if tok.flags.contains_key("text") { "set".into() } else { "get".into() });
                    if mode == "set" {
                        let text = flag_str(&tok.flags, "text").map(String::from).unwrap_or_else(|| {
                            rest.iter().skip(1).cloned().chain(tok.extra.iter().cloned()).collect::<Vec<_>>().join(" ")
                        });
                        (json!({"action": "clipboard", "subaction": "set", "text": text}), false)
                    } else if mode == "get" {
                        (json!({"action": "clipboard", "subaction": "get"}), false)
                    } else {
                        return Err("vm clipboard usage: vm clipboard <slot> [get | set <text>]".into());
                    }
                }
                "location" => {
                    let lat = flag_str(&tok.flags, "lat").map(String::from).or_else(|| rest.first().cloned()).unwrap_or_default();
                    let lon = flag_str(&tok.flags, "lon").map(String::from).or_else(|| rest.get(1).cloned()).unwrap_or_default();
                    if !is_num(&lat) || !is_num(&lon) {
                        return Err("vm location requires <slot> <lat> <lon>".into());
                    }
                    (json!({"action": "location", "lat": to_f64(&lat), "lon": to_f64(&lon)}), false)
                }
                "push" | "file_push" => {
                    if let Some(b64) = flag_str(&tok.flags, "base64") {
                        let remote = flag_str(&tok.flags, "remote").map(String::from).or_else(|| rest.first().cloned()).unwrap_or_default().trim().to_string();
                        if remote.is_empty() { return Err("vm push --base64 requires <remote_path>".into()); }
                        (json!({"action": "file_push", "remote_path": remote, "content_base64": b64}), false)
                    } else {
                        let local = flag_str(&tok.flags, "local").map(String::from).or_else(|| rest.first().cloned()).unwrap_or_default().trim().to_string();
                        let remote = flag_str(&tok.flags, "remote").map(String::from).or_else(|| rest.get(1).cloned()).unwrap_or_default().trim().to_string();
                        if local.is_empty() || remote.is_empty() { return Err("vm push requires <slot> <local_file> <remote_path>".into()); }
                        (json!({"action": "file_push", "local_path": abs_path(cwd, &local), "remote_path": remote}), false)
                    }
                }
                "pull" | "file_pull" => {
                    let remote = flag_str(&tok.flags, "remote").map(String::from).or_else(|| rest.first().cloned()).unwrap_or_default().trim().to_string();
                    if remote.is_empty() { return Err("vm pull requires <slot> <remote_path> [local_file]".into()); }
                    let local = flag_str(&tok.flags, "local").or_else(|| flag_str(&tok.flags, "out")).map(String::from).or_else(|| rest.get(1).cloned()).unwrap_or_default().trim().to_string();
                    let mut m = Map::new();
                    m.insert("action".into(), json!("file_pull"));
                    m.insert("remote_path".into(), json!(remote));
                    if !local.is_empty() { m.insert("local_path".into(), json!(abs_path(cwd, &local))); }
                    (Value::Object(m), false)
                }
                "logs" => {
                    let mut m = Map::new();
                    m.insert("action".into(), json!("logs"));
                    if let Some(l) = flag_num(&tok.flags, "lines").or_else(|| flag_num(&tok.flags, "limit")) { m.insert("lines".into(), json!(l)); }
                    if let Some(f) = flag_str(&tok.flags, "filter") { m.insert("filter".into(), json!(f)); }
                    if let Some(b) = flag_str(&tok.flags, "bundle") { m.insert("bundle_id".into(), json!(b)); }
                    (Value::Object(m), false)
                }
                "processes" | "ps" => {
                    let mut m = Map::new();
                    m.insert("action".into(), json!("processes"));
                    if let Some(l) = flag_num(&tok.flags, "lines").or_else(|| flag_num(&tok.flags, "limit")) { m.insert("lines".into(), json!(l)); }
                    if let Some(f) = flag_str(&tok.flags, "filter") { m.insert("filter".into(), json!(f)); }
                    (Value::Object(m), false)
                }
                "apps" => {
                    let mut m = Map::new();
                    m.insert("action".into(), json!("apps"));
                    if let Some(s) = flag_str(&tok.flags, "scope") { m.insert("scope".into(), json!(s)); }
                    if let Some(f) = flag_str(&tok.flags, "filter") { m.insert("filter".into(), json!(f)); }
                    if let Some(l) = flag_num(&tok.flags, "lines").or_else(|| flag_num(&tok.flags, "limit")) { m.insert("lines".into(), json!(l)); }
                    (Value::Object(m), false)
                }
                "network" => {
                    let mut m = Map::new();
                    m.insert("action".into(), json!("network"));
                    if let Some(l) = flag_num(&tok.flags, "lines").or_else(|| flag_num(&tok.flags, "limit")) { m.insert("lines".into(), json!(l)); }
                    if let Some(f) = flag_str(&tok.flags, "filter") { m.insert("filter".into(), json!(f)); }
                    (Value::Object(m), false)
                }
                "baseline" => (json!({"action": "baseline"}), false),
                "checkpoint" => {
                    let subaction = rest.first().map(|s| s.to_lowercase()).unwrap_or_else(|| "list".into());
                    let name = flag_str(&tok.flags, "name").map(String::from).or_else(|| rest.get(1).cloned()).unwrap_or_default().trim().to_string();
                    if subaction != "list" && name.is_empty() { return Err(format!("vm checkpoint {subaction} requires <name>")); }
                    let mut m = Map::new();
                    m.insert("action".into(), json!("checkpoint"));
                    m.insert("subaction".into(), json!(subaction));
                    if !name.is_empty() { m.insert("name".into(), json!(name)); }
                    if flag_bool(&tok.flags, "no-wait") { m.insert("wait_ready".into(), json!(false)); }
                    (Value::Object(m), false)
                }
                "verify" => {
                    let mut m = Map::new();
                    m.insert("action".into(), json!("verify"));
                    if let Some(fg) = flag_str(&tok.flags, "foreground") { m.insert("expected_foreground".into(), json!(fg)); }
                    if let Some(ui) = tok.multi.get("ui").filter(|v| !v.is_empty()) { m.insert("expected_ui_text".into(), json!(ui)); }
                    if let Some(fb) = tok.multi.get("forbid").filter(|v| !v.is_empty()) { m.insert("forbidden_ui_text".into(), json!(fb)); }
                    if let Some(cb) = flag_str(&tok.flags, "clipboard") { m.insert("expected_clipboard".into(), json!(cb)); }
                    if let Some(h) = flag_str(&tok.flags, "before-hash") { m.insert("before_frame_hash".into(), json!(h)); }
                    m.insert("require_no_crash".into(), json!(!flag_bool(&tok.flags, "allow-crash")));
                    (Value::Object(m), false)
                }
                "record" => {
                    let subaction = rest.first().map(|s| s.to_lowercase()).unwrap_or_else(|| "status".into());
                    let out = flag_str(&tok.flags, "out").map(|p| abs_path(cwd, p)).unwrap_or_default();
                    let mut m = Map::new();
                    m.insert("action".into(), json!("record"));
                    m.insert("subaction".into(), json!(subaction));
                    if !out.is_empty() { m.insert("out".into(), json!(out)); }
                    if let Some(fps) = flag_num(&tok.flags, "fps") { m.insert("fps".into(), json!(fps)); }
                    if let Some(ms) = flag_num(&tok.flags, "max-secs") { m.insert("max_secs".into(), json!(ms)); }
                    (Value::Object(m), false)
                }
                "exec" => {
                    let parts: Vec<String> = if !tok.extra.is_empty() { tok.extra.clone() } else { rest.clone() };
                    let command = parts.join(" ").trim().to_string();
                    if command.is_empty() { return Err("vm exec requires <slot> [--] <command...>".into()); }
                    (json!({"action": "exec", "command": command}), false)
                }
                other => return Err(format!("unknown vm subcommand: {other}\nRun `mobile-sandbox vm --help` for supported commands.")),
            };
            VmKind::Action { slot, payload: action_payload.0, table: action_payload.1 }
        }
    };

    Ok(VmCommand { kind, transport })
}

fn abs_path(cwd: &Path, p: &str) -> String {
    let path = Path::new(p);
    let full = if path.is_absolute() { path.to_path_buf() } else { cwd.join(path) };
    full.to_string_lossy().into_owned()
}

fn headers_for(transport_owner: &str, token: &str) -> Vec<(String, String)> {
    let mut h = Vec::new();
    if !token.is_empty() { h.push(("X-Sandbox-Token".to_string(), token.to_string())); }
    if !transport_owner.trim().is_empty() { h.push(("X-Sandbox-Owner".to_string(), transport_owner.trim().to_string())); }
    h
}

fn hdr_refs<'a>(owned: &'a [(String, String)]) -> Vec<(&'a str, &'a str)> {
    owned.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect()
}

fn response_failed(status: u16, data: &Value) -> bool {
    status >= 400 || data.get("ok").and_then(|v| v.as_bool()) == Some(false) || data.get("verdict").and_then(|v| v.as_str()) == Some("fail")
}

fn print_json(v: &Value) {
    println!("{}", serde_json::to_string_pretty(v).unwrap_or_else(|_| v.to_string()));
}

async fn run_vm_cli(raw_args: &[String]) -> i32 {
    let parsed = match parse_vm_args(raw_args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("mobile-sandbox error: {e}");
            return 1;
        }
    };
    if matches!(parsed.kind, VmKind::Help) {
        println!("{VM_HELP}");
        return 0;
    }
    if parsed.transport.direct {
        eprintln!("mobile-sandbox error: --direct is only supported by the Node CLI (`node src/cli.mjs vm --direct ...`); the Rust binary routes via the HTTP gateway (`mobile-sandbox serve` / --gateway URL)");
        return 2;
    }

    let http = HttpPool::new();
    let base = &parsed.transport.url;
    let owner_hdrs = headers_for(&parsed.transport.owner, &parsed.transport.token);
    let hrefs = hdr_refs(&owner_hdrs);

    match parsed.kind {
        VmKind::Help => 0,
        VmKind::Status { fresh, json: as_json } => {
            let path = if fresh { "/vms?fresh=1" } else { "/vms" };
            match http.get_json(&format!("{base}{path}"), &hrefs, 45_000).await {
                Ok((status, data)) => {
                    if as_json {
                        print_json(&data);
                    } else if let Ok(report) = serde_json::from_value::<FleetStatusReport>(data.clone()) {
                        println!("{}", format_fleet_table(&report));
                    } else {
                        print_json(&data);
                    }
                    if status >= 400 || data.get("ok").and_then(|v| v.as_bool()) == Some(false) { 1 } else { 0 }
                }
                Err(e) => {
                    print_json(&json!({"ok": false, "error": e}));
                    1
                }
            }
        }
        VmKind::Capabilities { slot } => {
            let url = if slot.is_empty() { format!("{base}/vms/capabilities") } else { format!("{base}/vms/capabilities?slot={}", url_encode(&slot)) };
            emit_get(&http, &url, &hrefs).await
        }
        VmKind::Claim { body } => {
            emit_post(&http, &format!("{base}/vms/claim"), &hrefs, &body).await
        }
        VmKind::Release { body } => {
            emit_post(&http, &format!("{base}/vms/release"), &hrefs, &body).await
        }
        VmKind::Batch { ops } => {
            emit_post(&http, &format!("{base}/vms/batch"), &hrefs, &json!({"ops": ops})).await
        }
        VmKind::Env { env_sub, slot, body } => {
            let is_get = matches!(env_sub.as_str(), "stats" | "trajectory");
            if is_get {
                let q = if env_sub == "trajectory" && !slot.is_empty() { format!("?slot={}", url_encode(&slot)) } else { String::new() };
                emit_get(&http, &format!("{base}/vms/env/{env_sub}{q}"), &hrefs).await
            } else {
                emit_post(&http, &format!("{base}/vms/env/{env_sub}"), &hrefs, &body).await
            }
        }
        VmKind::Screenshot { slot, out, opts } => {
            let mut q = vec![format!("slot={}", url_encode(&slot)), format!("format={}", url_encode(&opts.format))];
            if opts.width > 0.0 { q.push(format!("width={}", opts.width)); }
            if opts.height > 0.0 { q.push(format!("height={}", opts.height)); }
            if opts.fresh { q.push("fresh=1".into()); }
            if opts.settle { q.push("settle=1".into()); }
            if opts.som { q.push("som=1".into()); }
            if opts.source != "auto" { q.push(format!("source={}", url_encode(&opts.source))); }
            let url = format!("{base}/vms/frame?{}", q.join("&"));
            match http.request("GET", &url, &hrefs, None, 45_000).await {
                Ok(resp) => {
                    if resp.status >= 400 {
                        let v = resp.json().unwrap_or_else(|_| json!({"ok": false, "error": format!("gateway HTTP {}", resp.status), "raw": resp.text()}));
                        print_json(&v);
                        return 1;
                    }
                    let format = resp.header("x-frame-format").unwrap_or(&opts.format).to_string();
                    let transport = resp.header("x-frame-transport").unwrap_or("gateway").to_string();
                    let cached = resp.header("x-frame-cached") == Some("1");
                    if !out.is_empty() {
                        if let Some(parent) = Path::new(&out).parent() {
                            let _ = fs::create_dir_all(parent);
                        }
                        if let Err(e) = fs::write(&out, &resp.body) {
                            eprintln!("mobile-sandbox error: write screenshot failed: {e}");
                            return 1;
                        }
                        print_json(&json!({"ok": true, "slot": slot, "out": out, "format": format, "bytes": resp.body.len(), "cached": cached, "transport": transport, "via": "gateway"}));
                    } else {
                        print_json(&json!({"ok": true, "slot": slot, "format": format, "bytes": resp.body.len(), "cached": cached, "transport": transport, "via": "gateway", "data_base64": base64::engine::general_purpose::STANDARD.encode(&resp.body)}));
                    }
                    0
                }
                Err(e) => {
                    print_json(&json!({"ok": false, "error": e}));
                    1
                }
            }
        }
        VmKind::Action { slot, payload, table } => {
            let mut req_payload = payload;
            let mut pull_out_local = String::new();
            if let Some(obj) = req_payload.as_object_mut() {
                if obj.get("action").and_then(|v| v.as_str()) == Some("file_push") {
                    if let Some(lp) = obj.get("local_path").and_then(|v| v.as_str()).map(String::from) {
                        match fs::read(&lp) {
                            Ok(buf) => {
                                obj.remove("local_path");
                                obj.insert("content_base64".into(), json!(base64::engine::general_purpose::STANDARD.encode(buf)));
                            }
                            Err(e) => {
                                print_json(&json!({"ok": false, "error": "read_local_file_failed", "message": e.to_string(), "local_path": lp}));
                                return 1;
                            }
                        }
                    }
                } else if obj.get("action").and_then(|v| v.as_str()) == Some("file_pull") {
                    if let Some(lp) = obj.remove("local_path").and_then(|v| v.as_str().map(String::from)) {
                        pull_out_local = lp;
                    }
                }
            }
            let mut body = Map::new();
            body.insert("slot".into(), json!(slot));
            if let Some(obj) = req_payload.as_object() {
                for (k, v) in obj { body.insert(k.clone(), v.clone()); }
            }
            match http.post_json(&format!("{base}/vms/action"), &hrefs, &Value::Object(body), 120_000).await {
                Ok((status, mut data)) => {
                    if !pull_out_local.is_empty() && data.get("ok").and_then(|v| v.as_bool()) != Some(false) {
                        if let Some(b64) = data.get("content_base64").and_then(|v| v.as_str()).map(String::from) {
                            if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(b64) {
                                if let Some(parent) = Path::new(&pull_out_local).parent() { let _ = fs::create_dir_all(parent); }
                                if fs::write(&pull_out_local, bytes).is_ok() {
                                    if let Some(m) = data.as_object_mut() {
                                        m.insert("local_path".into(), json!(pull_out_local));
                                    }
                                }
                            }
                        }
                    }
                    if table {
                        if let Some(s) = data.get("snapshot").and_then(|v| v.as_str()) {
                            println!("{s}");
                        } else {
                            print_json(&data);
                        }
                    } else {
                        print_json(&data);
                    }
                    if response_failed(status, &data) { 1 } else { 0 }
                }
                Err(e) => {
                    print_json(&json!({"ok": false, "error": e}));
                    1
                }
            }
        }
    }
}

async fn emit_get(http: &HttpPool, url: &str, hrefs: &[(&str, &str)]) -> i32 {
    match http.get_json(url, hrefs, 45_000).await {
        Ok((status, data)) => {
            let failed = response_failed(status, &data);
            print_json(&data);
            if failed { 1 } else { 0 }
        }
        Err(e) => {
            print_json(&json!({"ok": false, "error": e}));
            1
        }
    }
}

async fn emit_post(http: &HttpPool, url: &str, hrefs: &[(&str, &str)], body: &Value) -> i32 {
    match http.post_json(url, hrefs, body, 120_000).await {
        Ok((status, data)) => {
            let failed = response_failed(status, &data);
            print_json(&data);
            if failed { 1 } else { 0 }
        }
        Err(e) => {
            print_json(&json!({"ok": false, "error": e}));
            1
        }
    }
}

fn flag_value(args: &[String], name: &str, fallback: &str) -> String {
    args.iter().position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
        .unwrap_or_else(|| fallback.to_string())
}

fn bin_on_path(bin: &str) -> bool {
    if bin.contains('/') {
        return Path::new(bin).is_file();
    }
    if let Ok(paths) = env::var("PATH") {
        for dir in paths.split(':') {
            if Path::new(dir).join(bin).is_file() {
                return true;
            }
        }
    }
    false
}

async fn run_command_capture(program: &str, args: &[&str], timeout_ms: u64) -> Option<std::process::Output> {
    let fut = tokio::process::Command::new(program).args(args).output();
    match tokio::time::timeout(Duration::from_millis(timeout_ms), fut).await {
        Ok(Ok(out)) => Some(out),
        _ => None,
    }
}

async fn run_init(args: &[String]) -> i32 {
    let dir = flag_value(args, "--dir", &types::default_vm_tools_dir().to_string_lossy());
    let dir_path = PathBuf::from(&dir);
    let dir_abs = if dir_path.is_absolute() { dir_path.clone() } else { env::current_dir().unwrap_or_else(|_| PathBuf::from(".")).join(&dir_path) };
    let dir_s = dir_abs.to_string_lossy().into_owned();
    let out = flag_value(args, "--out", &dir_abs.join("fleet.json").to_string_lossy());
    let out_path = PathBuf::from(&out);
    let force = args.iter().any(|a| a == "--force");

    for sub in ["keys", "state", "files", "artifacts", "images", "instances", "android-avd"] {
        let _ = fs::create_dir_all(dir_abs.join(sub));
    }

    let kvm_ready = Path::new("/dev/kvm").exists();
    let adb_bin = types::find_adb_bin();
    let adb_present = bin_on_path(&adb_bin);
    let qemu_available = bin_on_path("qemu-system-x86_64");

    let mut android_pool_slots: Vec<u64> = Vec::new();
    if let Ok(entries) = fs::read_dir(dir_abs.join("android-avd")) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if let Some(rest) = name.strip_prefix("pool_android16_") {
                if let Some(num) = rest.strip_suffix(".avd") {
                    if let Ok(n) = num.parse::<u64>() { android_pool_slots.push(n); }
                }
            }
        }
    }
    android_pool_slots.sort_unstable();

    let mut win11_vm_ids: Vec<u64> = Vec::new();
    let mut linux_vms: Vec<Value> = Vec::new();
    if let Ok(entries) = fs::read_dir(dir_abs.join("instances")) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let Some(num) = name.strip_prefix("vm-") else { continue };
            let Ok(vmid) = num.parse::<u64>() else { continue };
            if !name[num.len() + 3..].is_empty() { continue; }
            let meta = fs::read_to_string(dir_abs.join("instances").join(&name).join("meta.env")).unwrap_or_default();
            if meta.to_lowercase().contains("vm_os=win") || vmid >= 20 {
                win11_vm_ids.push(vmid);
            } else {
                linux_vms.push(json!({"vmid": vmid, "slot": format!("linux-{vmid}"), "os": "Linux KVM", "role": ""}));
            }
        }
    }
    win11_vm_ids.sort_unstable();
    linux_vms.sort_by_key(|v| v["vmid"].as_u64().unwrap_or(0));

    let mut detected_adb = Vec::new();
    if adb_present {
        if let Some(out) = run_command_capture(&adb_bin, &["devices"], 3000).await {
            let stdout = String::from_utf8_lossy(&out.stdout);
            for line in stdout.lines().skip(1) {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 2 && parts[1] == "device" {
                    detected_adb.push(parts[0].to_string());
                }
            }
        }
    }

    let user = types::default_username();
    let fleet_cfg = json!({
        "hostName": types::default_hostname(),
        "vmToolsDir": dir_s,
        "sshUser": user,
        "winSshUser": "Administrator",
        "adbBin": adb_bin,
        "mobileSandboxUrl": env::var("MOBILE_SANDBOX_URL").unwrap_or_else(|_| "http://127.0.0.1:8796".into()),
        "androidProd": [],
        "androidPoolSlots": android_pool_slots,
        "win11VmIds": win11_vm_ids,
        "linuxVms": linux_vms,
        "iosHost": { "hubUrl": env::var("MOBILE_SANDBOX_IOS_HUB_URL").unwrap_or_default(), "slots": [] },
        "macosHost": { "hubUrl": env::var("MOBILE_SANDBOX_MACOS_HUB_URL").unwrap_or_default(), "slots": [] },
        "arm64Remote": [],
    });

    let mut wrote = false;
    if !out_path.exists() || force {
        if let Some(parent) = out_path.parent() { let _ = fs::create_dir_all(parent); }
        let mut text = serde_json::to_string_pretty(&fleet_cfg).unwrap_or_else(|_| "{}".into());
        text.push('\n');
        match fs::write(&out_path, text) {
            Ok(()) => wrote = true,
            Err(e) => {
                print_json(&json!({"ok": false, "error": format!("write fleet.json failed: {e}")}));
                return 1;
            }
        }
    }

    let linux_slots: Vec<String> = linux_vms.iter().filter_map(|v| v["slot"].as_str().map(String::from)).collect();
    print_json(&json!({
        "ok": true,
        "wrote": wrote,
        "fleet_config": out_path,
        "vm_tools_dir": dir_abs,
        "host": {
            "hostname": fleet_cfg["hostName"],
            "platform": env::consts::OS,
            "kvm_ready": kvm_ready,
            "adb_bin": if adb_present { Some(&adb_bin) } else { None },
            "adb_devices": detected_adb,
            "qemu_available": qemu_available,
        },
        "discovered": {
            "android_pool_slots": android_pool_slots,
            "win11_vm_ids": win11_vm_ids,
            "linux_vms": linux_slots,
        },
        "next_steps": [
            format!("export MOBILE_SANDBOX_FLEET_CONFIG={}", out_path.display()),
            "mobile-sandbox doctor".to_string(),
            "mobile-sandbox serve --host 127.0.0.1 --port 8796".to_string(),
        ],
    }));
    0
}

async fn run_doctor(args: &[String]) -> i32 {
    let gw_url = trim_trailing_slash(&flag_value(args, "--gateway", &flag_value(args, "--url", &env::var("MOBILE_SANDBOX_URL").unwrap_or_else(|_| "http://127.0.0.1:8796".into()))));
    let kvm_ready = Path::new("/dev/kvm").exists();
    let adb_bin = types::find_adb_bin();
    let cfg = types::FleetConfig::load(None, None);
    let vm_tools_bin = Path::new(&cfg.vm_tools_dir).join("bin");
    let has_tool = |name: &str| -> bool {
        vm_tools_bin.join(name).is_file() || bin_on_path(name)
    };
    let check_tool = |name: &str| {
        let present = has_tool(name);
        json!({"available": present})
    };
    let qemu_ok = has_tool("qemu-system-x86_64");
    let swtpm_ok = has_tool("swtpm");
    let ffmpeg_ok = has_tool("ffmpeg");
    let tesseract_ok = has_tool("tesseract");

    let adb_ok = if bin_on_path(&adb_bin) {
        run_command_capture(&adb_bin, &["devices"], 3000).await.map(|o| o.status.success()).unwrap_or(false)
    } else { false };

    let http = HttpPool::new();
    let gw_probe = match http.get_json(&format!("{gw_url}/vms"), &[], 3000).await {
        Ok((status, data)) => json!({"reachable": status < 400, "status": status, "total_slots": data.get("total").and_then(|v| v.as_u64()).unwrap_or(0)}),
        Err(e) => json!({"reachable": false, "error": e}),
    };
    let gw_reachable = gw_probe["reachable"].as_bool().unwrap_or(false);
    let ok = kvm_ready && (gw_reachable || adb_ok || qemu_ok);

    print_json(&json!({
        "ok": ok,
        "kvm_ready": kvm_ready,
        "gateway": {
            "url": gw_url,
            "reachable": gw_reachable,
            "status": gw_probe.get("status").cloned().unwrap_or(Value::Null),
            "total_slots": gw_probe.get("total_slots").cloned().unwrap_or(json!(0)),
            "error": gw_probe.get("error").cloned().unwrap_or(Value::Null),
        },
        "platforms": types::VM_PLATFORMS,
        "tools": {
            "adb": { "available": bin_on_path(&adb_bin), "bin": adb_bin, "working": adb_ok },
            "qemu-system-x86_64": { "available": qemu_ok },
            "swtpm": { "available": swtpm_ok },
            "ffmpeg": { "available": ffmpeg_ok },
            "tesseract": { "available": tesseract_ok },
        },
        "android": { "kvm": kvm_ready, "adb": if adb_ok { json!(adb_bin) } else { Value::Null } },
        "desktop": { "kvm": { "accessible": kvm_ready }, "qemu": { "available": qemu_ok }, "swtpm": check_tool("swtpm"), "ffmpeg": check_tool("ffmpeg"), "tesseract": check_tool("tesseract") },
    }));
    if ok { 0 } else { 1 }
}

fn extract_flag(args: &[String], flag: &str) -> Option<String> {
    for (i, a) in args.iter().enumerate() {
        if a == flag {
            return args.get(i + 1).cloned();
        }
        if let Some(v) = a.strip_prefix(&format!("{flag}=")) {
            return Some(v.to_string());
        }
    }
    None
}

pub async fn run() {
    let argv: Vec<String> = env::args().collect();
    let invoked_as = argv.first().and_then(|p| Path::new(p).file_name()).map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    if invoked_as.ends_with("mobile-sandbox-mcp") {
        run_mcp_stdio().await;
        return;
    }

    let args: Vec<String> = argv.into_iter().skip(1).collect();
    let cmd = args.first().map(|s| s.as_str()).unwrap_or("doctor");
    let code = match cmd {
        "-h" | "--help" | "help" => {
            println!("{ROOT_HELP}");
            0
        }
        "--version" | "-V" | "version" => {
            println!("{}", types::VERSION);
            0
        }
        "serve" => {
            let host = extract_flag(&args[1..], "--host").or_else(|| env::var("MOBILE_SANDBOX_HOST").ok()).unwrap_or_else(|| "127.0.0.1".into());
            let port_s = extract_flag(&args[1..], "--port").or_else(|| env::var("MOBILE_SANDBOX_PORT").ok()).unwrap_or_else(|| "8796".into());
            let port: u16 = port_s.parse().unwrap_or(8796);
            match crate::gateway::serve_gateway(&host, port).await {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("mobile-sandbox serve error: {e}");
                    1
                }
            }
        }
        "mcp" => {
            run_mcp_stdio().await;
            0
        }
        "init" => run_init(&args[1..]).await,
        "doctor" => run_doctor(&args[1..]).await,
        "vm" => run_vm_cli(&args[1..]).await,
        other => {
            eprintln!("mobile-sandbox error: unknown command: {other}\nRun `mobile-sandbox --help` for usage.");
            1
        }
    };
    if code != 0 {
        std::process::exit(code);
    }
}

pub fn mcp_core_tools() -> Vec<Value> {
    let mut control_props = Map::new();
    for chunk in [
        json!({
            "slot": { "type": "string" },
            "owner": { "type": "string", "description": "Lease owner identity (required when operating on a claimed slot)." },
            "action": {
                "type": "string",
                "enum": [
                    "capabilities", "baseline", "screenshot", "snapshot", "foreground",
                    "tap", "click", "double_click", "right_click", "swipe", "scroll", "drag",
                    "type", "key", "hotkey", "button", "launch", "clipboard", "location",
                    "logs", "processes", "apps", "network",
                    "checkpoint", "verify", "record", "file_push", "file_pull", "exec", "batch"
                ]
            },
            "target": { "type": "string" },
            "coord_space": { "type": "string", "enum": ["viewport", "norm1000"] },
            "observe": { "type": "string", "enum": ["none", "diff", "full"] },
            "settle_ms": { "type": "number" },
            "som": { "type": "boolean" },
            "x": { "type": "number" },
            "y": { "type": "number" },
            "x2": { "type": "number" },
            "y2": { "type": "number" },
            "width": { "type": "number" },
            "height": { "type": "number" }
        }),
        json!({
            "direction": { "type": "string", "enum": ["up", "down", "left", "right"] },
            "amount": { "type": "number" },
            "format": { "type": "string", "enum": ["png", "jpeg"] },
            "fresh": { "type": "boolean" },
            "settle": { "type": "boolean" },
            "source": { "type": "string", "enum": ["auto", "vnc", "qmp"] },
            "ocr": { "type": "boolean" },
            "compact": { "type": "boolean" },
            "diff": { "type": "boolean" },
            "after": { "type": "string", "enum": ["none", "diff", "full"] },
            "text": { "type": "string" },
            "key": { "type": "string" },
            "keys": { "type": "string" },
            "name": { "type": "string" },
            "app": { "type": "string" },
            "package": { "type": "string" }
        }),
        json!({
            "bundle_id": { "type": "string" },
            "url": { "type": "string" },
            "subaction": { "type": "string" },
            "lat": { "type": "number" },
            "lon": { "type": "number" },
            "lines": { "type": "number" },
            "limit": { "type": "number" },
            "filter": { "type": "string" },
            "scope": { "type": "string", "enum": ["all", "third-party", "system"] },
            "max": { "type": "number" },
            "command": { "type": "string" },
            "button": { "type": "string", "enum": ["left", "right", "middle"] },
            "expected_foreground": { "type": "string" },
            "expected_ui_text": { "type": "array", "items": { "type": "string" } },
            "forbidden_ui_text": { "type": "array", "items": { "type": "string" } },
            "expected_clipboard": { "type": "string" },
            "require_no_crash": { "type": "boolean" },
            "before_frame_hash": { "type": "string" }
        }),
        json!({
            "file_checks": { "type": "array", "items": { "type": "object" } },
            "sqlite_checks": { "type": "array", "items": { "type": "object" } },
            "process_checks": { "type": "array", "items": { "type": "object" } },
            "wait_ready": { "type": "boolean" },
            "out": { "type": "string" },
            "fps": { "type": "number" },
            "max_secs": { "type": "number" },
            "remote_path": { "type": "string" },
            "local_path": { "type": "string" },
            "content_base64": { "type": "string" },
            "steps": { "type": "array", "items": { "type": "object" } },
            "allow_host_control": { "type": "boolean" }
        }),
    ] {
        if let Some(obj) = chunk.as_object() {
            for (k, v) in obj { control_props.insert(k.clone(), v.clone()); }
        }
    }

    vec![
        json!({
            "name": "sandbox_vm_fleet",
            "description": "Inspect 5-platform VM fleet status/usage (Android, iOS, macOS, Windows, Linux) or claim/release an exclusive slot lease.",
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": { "type": "string", "enum": ["status", "capabilities", "claim", "release"] },
                    "slot": { "type": "string" },
                    "by": { "type": "string" },
                    "owner": { "type": "string" },
                    "purpose": { "type": "string" },
                    "ttl_min": { "type": "number" },
                    "force": { "type": "boolean" }
                }
            }
        }),
        json!({
            "name": "sandbox_vm_control",
            "description": "Unified 5-platform control, observation, semantic target click, file transfer, verification, checkpoints, and MP4 recording (Android, iOS, macOS, Windows, Linux).",
            "inputSchema": {
                "type": "object",
                "required": ["slot", "action"],
                "properties": Value::Object(control_props)
            }
        }),
        json!({
            "name": "sandbox_vm_batch",
            "description": "Run 1..32 parallel cross-platform operations (screenshots or actions) across multiple VM slots in a single round-trip.",
            "inputSchema": {
                "type": "object",
                "required": ["ops"],
                "properties": {
                    "owner": { "type": "string" },
                    "ops": { "type": "array", "items": { "type": "object" } }
                }
            }
        }),
    ]
}

fn mcp_android_profile_ext_tools() -> Vec<Value> {
    vec![
        json!({ "name": "mobile_sms_send", "description": "Inject a simulated SMS (e.g. OTP) into an authorized Android test emulator.", "inputSchema": { "type": "object", "required": ["sender", "message"], "properties": { "sender": { "type": "string" }, "message": { "type": "string" }, "phone": { "type": "string" }, "owner": { "type": "string" } } } }),
        json!({ "name": "mobile_sms_inbox", "description": "Read recent SMS messages from the Android emulator inbox.", "inputSchema": { "type": "object", "properties": { "limit": { "type": "number" }, "phone": { "type": "string" }, "owner": { "type": "string" } } } }),
        json!({ "name": "mobile_persona", "description": "Set Android emulator timezone, locale, or GPS coordinates.", "inputSchema": { "type": "object", "properties": { "timezone": { "type": "string" }, "locale": { "type": "string" }, "lat": { "type": "number" }, "lon": { "type": "number" }, "phone": { "type": "string" }, "owner": { "type": "string" } } } }),
        json!({ "name": "mobile_device", "description": "Inspect or control Android virtual hardware: status, battery, gps, fingerprint, phone, network, orientation, brightness, posture, animations, sensor, physical.", "inputSchema": { "type": "object", "required": ["action"], "properties": { "action": { "type": "string", "enum": ["status", "battery", "gps", "fingerprint", "phone", "network", "orientation", "brightness", "posture", "animations", "sensor", "physical"] }, "params": { "type": "object" }, "phone": { "type": "string" }, "owner": { "type": "string" } } } }),
        json!({ "name": "mobile_notifications", "description": "List or clear Android system notifications.", "inputSchema": { "type": "object", "required": ["action"], "properties": { "action": { "type": "string", "enum": ["list", "clear"] }, "limit": { "type": "number" }, "phone": { "type": "string" }, "owner": { "type": "string" } } } }),
    ]
}

pub fn mcp_all_tools() -> Vec<Value> {
    let mut tools = mcp_core_tools();
    tools.extend(mcp_android_profile_ext_tools());
    tools.extend(vec![
        json!({ "name": "mobile_screenshot", "description": "[Legacy Android] Capture current screen PNG (base64) + UI hierarchy summary.", "inputSchema": { "type": "object", "properties": { "phone": { "type": "string" }, "include_hierarchy": { "type": "boolean" }, "fresh": { "type": "boolean" } } } }),
        json!({ "name": "mobile_tap", "description": "[Legacy Android] Tap coordinates (x, y) on the sandbox screen.", "inputSchema": { "type": "object", "required": ["x", "y"], "properties": { "x": { "type": "number" }, "y": { "type": "number" }, "phone": { "type": "string" } } } }),
        json!({ "name": "mobile_swipe", "description": "[Legacy Android] Swipe from (x, y) to (x2, y2).", "inputSchema": { "type": "object", "required": ["x", "y", "x2", "y2"], "properties": { "x": { "type": "number" }, "y": { "type": "number" }, "x2": { "type": "number" }, "y2": { "type": "number" }, "steps": { "type": "number" }, "phone": { "type": "string" } } } }),
        json!({ "name": "mobile_type", "description": "[Legacy Android] Type text or press a key (GoBack/GoHome/Enter/Backspace).", "inputSchema": { "type": "object", "properties": { "text": { "type": "string" }, "key": { "type": "string" }, "phone": { "type": "string" } } } }),
        json!({ "name": "mobile_launch", "description": "[Legacy Android] Launch an Android package or open an http(s) URL.", "inputSchema": { "type": "object", "properties": { "package": { "type": "string" }, "url": { "type": "string" }, "phone": { "type": "string" } } } }),
        json!({ "name": "mobile_snapshot", "description": "[Legacy Android] List, save, load, or delete a named emulator checkpoint.", "inputSchema": { "type": "object", "required": ["action"], "properties": { "action": { "type": "string", "enum": ["list", "save", "load", "delete"] }, "name": { "type": "string" }, "phone": { "type": "string" } } } }),
        json!({ "name": "mobile_run_task", "description": "[Legacy Android] Run the autonomous hybrid vision+UI-tree operator with need_human safety gate.", "inputSchema": { "type": "object", "required": ["goal"], "properties": { "goal": { "type": "string" }, "max_steps": { "type": "number" }, "max_attempts": { "type": "number", "minimum": 1, "maximum": 5 }, "max_no_progress": { "type": "number", "minimum": 1, "maximum": 5 }, "perception": { "type": "string", "enum": ["hybrid", "vision"] }, "verify": { "type": "object" }, "kv_cache": { "type": "boolean" }, "phone": { "type": "string" } } } }),
        json!({ "name": "mobile_verify", "description": "[Legacy Android] Verify Android side effects and persistence with the Cairn decision kernel.", "inputSchema": { "type": "object", "properties": { "goal": { "type": "string" }, "nonce": { "type": "string" }, "expected_package": { "type": "string" }, "expected_activity": { "type": "string" }, "expected_timezone": { "type": "string" }, "expected_clipboard": { "type": "string" }, "expected_ui_text": { "type": "array", "items": { "type": "string" } }, "forbidden_ui_text": { "type": "array", "items": { "type": "string" } }, "expected_notifications": { "type": "array", "items": { "type": "object" } }, "file_checks": { "type": "array", "items": { "type": "object" } }, "content_queries": { "type": "array", "items": { "type": "object" } }, "require_no_crash": { "type": "boolean" }, "require_no_anr": { "type": "boolean" }, "expected_sender": { "type": "string" }, "check_sms": { "type": "boolean" }, "min_sms_date_ms": { "type": "number" }, "settings_keys": { "type": "array", "items": { "type": "object" } }, "phone": { "type": "string" } } } }),
        json!({ "name": "mobile_gesture", "description": "[Legacy Android] Execute multi-touch or advanced gestures: double_tap, long_press, drag, pinch.", "inputSchema": { "type": "object", "required": ["action"], "properties": { "action": { "type": "string", "enum": ["double_tap", "long_press", "drag", "pinch"] }, "x": { "type": "number" }, "y": { "type": "number" }, "x2": { "type": "number" }, "y2": { "type": "number" }, "cx": { "type": "number" }, "cy": { "type": "number" }, "start_dist": { "type": "number" }, "end_dist": { "type": "number" }, "ms": { "type": "number" }, "steps": { "type": "number" }, "phone": { "type": "string" } } } }),
        json!({ "name": "mobile_clipboard", "description": "[Legacy Android] Get or set emulator clipboard text over low-latency gRPC.", "inputSchema": { "type": "object", "required": ["action"], "properties": { "action": { "type": "string", "enum": ["get", "set"] }, "text": { "type": "string" }, "phone": { "type": "string" } } } }),
        json!({ "name": "mobile_app", "description": "[Legacy Android] Manage Android apps: list, launch, force_stop, clear_data, uninstall, grant_permissions, revoke_permissions, intent.", "inputSchema": { "type": "object", "required": ["action"], "properties": { "action": { "type": "string", "enum": ["list", "launch", "force_stop", "clear_data", "uninstall", "grant_permissions", "revoke_permissions", "intent"] }, "package": { "type": "string" }, "scope": { "type": "string", "enum": ["third-party", "system", "all"] }, "permissions": { "type": "array", "items": { "type": "string" } }, "intent_action": { "type": "string" }, "data_uri": { "type": "string" }, "component": { "type": "string" }, "extras": { "type": "object" }, "keep_data": { "type": "boolean" }, "phone": { "type": "string" } } } }),
        json!({ "name": "mobile_logcat", "description": "[Legacy Android] Read logcat, clear logcat, or scan for crashes and ANRs.", "inputSchema": { "type": "object", "required": ["action"], "properties": { "action": { "type": "string", "enum": ["read", "clear", "crashes"] }, "lines": { "type": "number" }, "filter": { "type": "string" }, "priority": { "type": "string" }, "phone": { "type": "string" } } } }),
        json!({ "name": "mobile_env", "description": "[Legacy Android] Gymnasium-style RL environment interface: reset, step, observe, trajectory, stats.", "inputSchema": { "type": "object", "required": ["action"], "properties": { "action": { "type": "string", "enum": ["reset", "step", "observe", "trajectory", "stats"] }, "params": { "type": "object" }, "phone": { "type": "string" } } } }),
    ]);
    tools
}

pub fn get_mcp_tools_for_profile(profile: &str) -> Vec<Value> {
    match profile.trim().to_lowercase().as_str() {
        "full" | "legacy" => mcp_all_tools(),
        "android" | "android-ext" => {
            let mut t = mcp_core_tools();
            t.extend(mcp_android_profile_ext_tools());
            t
        }
        _ => mcp_core_tools(),
    }
}

fn mcp_text_out(id: &Value, obj: &Value, is_error: bool) -> Value {
    let text = serde_json::to_string(obj).unwrap_or_else(|_| "{}".into());
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "isError": is_error,
            "content": [{ "type": "text", "text": text }]
        }
    })
}

fn mcp_result(id: &Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

async fn mcp_http_json(
    http: &HttpPool,
    method: &str,
    url: &str,
    hdrs: &[(&str, &str)],
    body: Option<&Value>,
    id: &Value,
) -> Value {
    let req = if method == "POST" {
        let payload = body.cloned().unwrap_or_else(|| json!({}));
        http.post_json(url, hdrs, &payload, 120_000).await
    } else {
        http.get_json(url, hdrs, 45_000).await
    };
    match req {
        Ok((status, data)) => {
            let is_err = response_failed(status, &data);
            mcp_text_out(id, &data, is_err)
        }
        Err(e) => mcp_text_out(id, &json!({"ok": false, "error": e}), true),
    }
}

fn phone_qs(args: &Value, extra: &str) -> String {
    let mut q: Vec<String> = Vec::new();
    if let Some(p) = args.get("phone").filter(|v| !v.is_null()) {
        q.push(format!("phone={}", url_encode(&p.as_str().map(String::from).unwrap_or_else(|| p.to_string()))));
    }
    if !extra.is_empty() {
        for pair in extra.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                q.push(format!("{k}={}", url_encode(&types::percent_decode(v, true))));
            }
        }
    }
    if q.is_empty() { String::new() } else { format!("?{}", q.join("&")) }
}

pub async fn handle_mcp_request(req: &Value, gateway_url: &str, profile: &str, http: &HttpPool) -> Option<Value> {
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");

    if method == "initialize" {
        return Some(mcp_result(&id, json!({
            "protocolVersion": "2024-11-05",
            "capabilities": { "tools": {} },
            "serverInfo": { "name": "mobile-sandbox-mcp", "version": types::VERSION }
        })));
    }
    if method == "ping" {
        return Some(mcp_result(&id, json!({})));
    }
    if method.starts_with("notifications/") {
        return None;
    }
    if req.get("id").is_none() {
        return None;
    }
    if method == "tools/list" {
        return Some(mcp_result(&id, json!({ "tools": get_mcp_tools_for_profile(profile) })));
    }
    if method != "tools/call" {
        return Some(json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32601, "message": format!("method not found: {method}") } }));
    }

    let name = req.pointer("/params/name").and_then(|v| v.as_str()).unwrap_or("");
    let empty_args = json!({});
    let args = req.pointer("/params/arguments").filter(|v| v.is_object()).unwrap_or(&empty_args);
    let base = trim_trailing_slash(gateway_url);

    let token = env::var("MOBILE_SANDBOX_TOKEN").unwrap_or_default();
    let env_owner = env::var("MOBILE_SANDBOX_OWNER").unwrap_or_default();
    let call_owner = args.get("owner").and_then(|v| v.as_str())
        .or_else(|| args.get("by").and_then(|v| v.as_str()))
        .unwrap_or(&env_owner)
        .trim()
        .to_string();
    let hdr_owned = headers_for(&call_owner, &token);
    let hrefs = hdr_refs(&hdr_owned);


    let invalid_action = |action: Option<&Value>| {
        let act = action.and_then(|v| v.as_str()).unwrap_or("");
        mcp_text_out(&id, &json!({"ok": false, "error": "invalid_action", "tool": name, "action": act}), true)
    };
    let action = args.get("action").and_then(|v| v.as_str()).unwrap_or("");

    let post_url = |route: &str| format!("{base}{route}{}", phone_qs(args, ""));

    match name {
        "sandbox_vm_fleet" => match action {
            "status" => Some(mcp_http_json(http, "GET", &format!("{base}/vms"), &hrefs, None, &id).await),
            "capabilities" => {
                let q = args.get("slot").and_then(|v| v.as_str()).filter(|s| !s.is_empty())
                    .map(|s| format!("?slot={}", url_encode(s))).unwrap_or_default();
                Some(mcp_http_json(http, "GET", &format!("{base}/vms/capabilities{q}"), &hrefs, None, &id).await)
            }
            "claim" => {
                let mut body = Map::new();
                body.insert("slot".into(), args.get("slot").cloned().unwrap_or(Value::Null));
                body.insert("by".into(), json!(args.get("by").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).unwrap_or(&call_owner)));
                insert_if(&mut body, "purpose", args.get("purpose"));
                insert_if(&mut body, "ttl_min", args.get("ttl_min"));
                body.insert("force".into(), json!(args.get("force").and_then(|v| v.as_bool()).unwrap_or(false)));
                Some(mcp_http_json(http, "POST", &format!("{base}/vms/claim"), &hrefs, Some(&Value::Object(body)), &id).await)
            }
            "release" => {
                let body = json!({
                    "slot": args.get("slot").cloned().unwrap_or(Value::Null),
                    "by": args.get("by").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).unwrap_or(&call_owner),
                    "force": args.get("force").and_then(|v| v.as_bool()).unwrap_or(false),
                });
                Some(mcp_http_json(http, "POST", &format!("{base}/vms/release"), &hrefs, Some(&body), &id).await)
            }
            other => Some(invalid_action(Some(&json!(other)))),
        },
        "sandbox_vm_batch" => {
            let ops = args.get("ops").and_then(|v| v.as_array());
            match ops.filter(|a| !a.is_empty()) {
                None => Some(mcp_text_out(&id, &json!({"ok": false, "error": "invalid_batch"}), true)),
                Some(ops) => {
                    let mut body = Map::new();
                    body.insert("ops".into(), Value::Array(ops.clone()));
                    if !call_owner.is_empty() { body.insert("owner".into(), json!(call_owner)); }
                    Some(mcp_http_json(http, "POST", &format!("{base}/vms/batch"), &hrefs, Some(&Value::Object(body)), &id).await)
                }
            }
        }
        "sandbox_vm_control" => {
            let slot = args.get("slot").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            if !vm_slot_re().is_match(&slot) {
                return Some(mcp_text_out(&id, &json!({"ok": false, "error": "invalid_slot", "slot": slot}), true));
            }
            let valid_actions = [
                "capabilities", "baseline", "screenshot", "snapshot", "foreground",
                "tap", "click", "double_click", "right_click", "swipe", "scroll", "drag",
                "type", "key", "hotkey", "button", "launch", "clipboard", "location",
                "logs", "processes", "apps", "network",
                "checkpoint", "verify", "record", "file_push", "file_pull", "exec", "batch",
            ];
            if !valid_actions.contains(&action) {
                return Some(invalid_action(Some(&json!(action))));
            }
            if action == "screenshot" {
                let mut q = vec![format!("slot={}", url_encode(&slot))];
                let is_jpeg = args.get("format").and_then(|v| v.as_str()) == Some("jpeg");
                if is_jpeg { q.push("format=jpeg".into()); }
                for k in ["width", "height"] {
                    if let Some(n) = args.get(k).and_then(|v| v.as_f64()).filter(|n| *n != 0.0) {
                        q.push(format!("{k}={}", n as i64));
                    }
                }
                for k in ["fresh", "settle", "som"] {
                    if args.get(k).and_then(|v| v.as_bool()).unwrap_or(false) { q.push(format!("{k}=1")); }
                }
                if let Some(src) = args.get("source").and_then(|v| v.as_str()).filter(|s| !s.is_empty() && *s != "auto") {
                    q.push(format!("source={}", url_encode(src)));
                }
                let url = format!("{base}/vms/frame.png?{}", q.join("&"));
                match http.request("GET", &url, &hrefs, None, 45_000).await {
                    Ok(resp) => {
                        if !(200..300).contains(&resp.status) {
                            let err_body = resp.json().unwrap_or_else(|_| json!({"ok": false, "error": format!("HTTP {}", resp.status)}));
                            return Some(mcp_text_out(&id, &err_body, true));
                        }
                        if let Ok(parsed) = resp.json() {
                            if response_failed(200, &parsed) {
                                return Some(mcp_text_out(&id, &parsed, true));
                            }
                        }
                        let b64 = base64::engine::general_purpose::STANDARD.encode(&resp.body);
                        let mime = if is_jpeg { "image/jpeg" } else { "image/png" };
                        let mut content = vec![json!({"type": "image", "data": b64, "mimeType": mime})];

                        let num_hdr = |k: &str| -> u64 { resp.header(k).and_then(|s| s.parse().ok()).unwrap_or(0) };
                        let vp_w = num_hdr("x-viewport-width");
                        let vp_h = num_hdr("x-viewport-height");
                        let frame_w = num_hdr("x-frame-width");
                        let frame_h = num_hdr("x-frame-height");
                        let frame_hash = resp.header("x-frame-hash").unwrap_or("").to_string();
                        let som_hdr = resp.header("x-frame-som").map(|v| v == "1" || v == "true").unwrap_or(false) || args.get("som").and_then(|v| v.as_bool()).unwrap_or(false);

                        let mut meta = Map::new();
                        meta.insert("slot".into(), json!(slot));
                        if frame_w > 0 { meta.insert("width".into(), json!(frame_w)); meta.insert("height".into(), json!(frame_h)); }
                        if vp_w > 0 { meta.insert("viewport".into(), json!({"width": vp_w, "height": vp_h, "unit": resp.header("x-viewport-unit").unwrap_or("px")})); }
                        if !frame_hash.is_empty() { meta.insert("frame_hash".into(), json!(frame_hash)); }
                        if som_hdr { meta.insert("som".into(), json!(true)); }
                        content.push(json!({"type": "text", "text": serde_json::to_string(&Value::Object(meta)).unwrap_or_default()}));

                        return Some(mcp_result(&id, json!({ "isError": false, "content": content })));
                    }
                    Err(e) => return Some(mcp_text_out(&id, &json!({"ok": false, "error": e}), true)),
                }
            }
            let mut body = args.as_object().cloned().unwrap_or_default();
            body.insert("slot".into(), json!(slot));
            Some(mcp_http_json(http, "POST", &format!("{base}/vms/action"), &hrefs, Some(&Value::Object(body)), &id).await)
        }
        "mobile_screenshot" => {
            let extra = if args.get("fresh").and_then(|v| v.as_bool()).unwrap_or(false) { "fresh=1" } else { "" };
            let f_url = format!("{base}/frame.png{}", phone_qs(args, extra));
            match http.request("GET", &f_url, &hrefs, None, 45_000).await {
                Ok(resp) if resp.status >= 200 && resp.status < 300 => {
                    let b64 = base64::engine::general_purpose::STANDARD.encode(&resp.body);
                    let mut content = vec![json!({"type": "image", "data": b64, "mimeType": "image/png"})];
                    if args.get("include_hierarchy").and_then(|v| v.as_bool()).unwrap_or(true) {
                        let h_url = format!("{base}/hierarchy{}", phone_qs(args, ""));
                        if let Ok(h) = http.request("GET", &h_url, &hrefs, None, 10_000).await {
                            if h.status >= 200 && h.status < 300 { content.push(json!({"type": "text", "text": h.text()})); }
                        }
                    }
                    Some(mcp_result(&id, json!({"isError": false, "content": content})))
                }
                Ok(resp) => Some(mcp_text_out(&id, &json!({"error": format!("HTTP {}", resp.status)}), true)),
                Err(e) => Some(mcp_text_out(&id, &json!({"error": e}), true)),
            }
        }
        "mobile_tap" => Some(mcp_http_json(http, "POST", &post_url("/touch"), &hrefs, Some(&json!({"action": "tap", "x": args.get("x"), "y": args.get("y")})), &id).await),
        "mobile_swipe" => {
            let body = json!({"action": "swipe", "x": args.get("x"), "y": args.get("y"), "x2": args.get("x2"), "y2": args.get("y2"), "steps": args.get("steps")});
            Some(mcp_http_json(http, "POST", &post_url("/touch"), &hrefs, Some(&body), &id).await)
        }
        "mobile_gesture" => {
            if !matches!(action, "double_tap" | "long_press" | "drag" | "pinch") { return Some(invalid_action(Some(&json!(action)))); }
            Some(mcp_http_json(http, "POST", &post_url("/touch"), &hrefs, Some(args), &id).await)
        }
        "mobile_type" => {
            let body = if args.get("text").is_some() { json!({"text": args.get("text")}) } else { json!({"key": args.get("key")}) };
            Some(mcp_http_json(http, "POST", &post_url("/key"), &hrefs, Some(&body), &id).await)
        }
        "mobile_clipboard" => match action {
            "get" => Some(mcp_http_json(http, "GET", &post_url("/clipboard"), &hrefs, None, &id).await),
            "set" => Some(mcp_http_json(http, "POST", &post_url("/clipboard"), &hrefs, Some(&json!({"text": args.get("text").cloned().unwrap_or_else(|| json!(""))})), &id).await),
            _ => Some(invalid_action(Some(&json!(action)))),
        },
        "mobile_launch" => Some(mcp_http_json(http, "POST", &post_url("/launch"), &hrefs, Some(&json!({"package": args.get("package"), "url": args.get("url")})), &id).await),
        "mobile_app" => {
            if action == "list" {
                let extra = args.get("scope").and_then(|v| v.as_str()).map(|s| format!("scope={}", url_encode(s))).unwrap_or_default();
                let url = format!("{base}/apps{}", phone_qs(args, &extra));
                return Some(mcp_http_json(http, "GET", &url, &hrefs, None, &id).await);
            }
            if !matches!(action, "launch" | "force_stop" | "clear_data" | "uninstall" | "grant_permissions" | "revoke_permissions" | "intent") {
                return Some(invalid_action(Some(&json!(action))));
            }
            Some(mcp_http_json(http, "POST", &post_url("/apps/action"), &hrefs, Some(args), &id).await)
        }
        "mobile_device" => {
            if action == "status" {
                let url = format!("{base}/device/status{}", phone_qs(args, ""));
                return Some(mcp_http_json(http, "GET", &url, &hrefs, None, &id).await);
            }
            let route = match action {
                "battery" => "/device/battery", "gps" => "/device/gps", "fingerprint" => "/device/fingerprint",
                "phone" => "/device/phone", "network" => "/device/network", "orientation" => "/device/orientation",
                "brightness" => "/device/brightness", "posture" => "/device/posture", "animations" => "/device/animations",
                "sensor" => "/device/sensor", "physical" => "/device/physical",
                _ => return Some(invalid_action(Some(&json!(action)))),
            };
            let body = args.get("params").filter(|v| v.is_object()).cloned().unwrap_or_else(|| json!({}));
            Some(mcp_http_json(http, "POST", &post_url(route), &hrefs, Some(&body), &id).await)
        }
        "mobile_notifications" => match action {
            "list" => {
                let extra = args.get("limit").and_then(|v| v.as_f64()).map(|n| format!("limit={}", n as i64)).unwrap_or_default();
                let url = format!("{base}/notifications{}", phone_qs(args, &extra));
                Some(mcp_http_json(http, "GET", &url, &hrefs, None, &id).await)
            }
            "clear" => Some(mcp_http_json(http, "POST", &post_url("/notifications/clear"), &hrefs, Some(&json!({})), &id).await),
            _ => Some(invalid_action(Some(&json!(action)))),
        },
        "mobile_logcat" => match action {
            "clear" => Some(mcp_http_json(http, "POST", &post_url("/logcat/clear"), &hrefs, Some(&json!({})), &id).await),
            "crashes" => {
                let extra = args.get("lines").and_then(|v| v.as_f64()).map(|n| format!("lines={}", n as i64)).unwrap_or_default();
                let url = format!("{base}/logcat/crashes{}", phone_qs(args, &extra));
                Some(mcp_http_json(http, "GET", &url, &hrefs, None, &id).await)
            }
            "read" => {
                let mut parts = Vec::new();
                if let Some(n) = args.get("lines").and_then(|v| v.as_f64()) { parts.push(format!("lines={}", n as i64)); }
                if let Some(f) = args.get("filter").and_then(|v| v.as_str()) { parts.push(format!("filter={}", url_encode(f))); }
                if let Some(p) = args.get("priority").and_then(|v| v.as_str()) { parts.push(format!("priority={}", url_encode(p))); }
                let url = format!("{base}/logcat{}", phone_qs(args, &parts.join("&")));
                Some(mcp_http_json(http, "GET", &url, &hrefs, None, &id).await)
            }
            _ => Some(invalid_action(Some(&json!(action)))),
        },
        "mobile_env" => match action {
            "trajectory" => Some(mcp_http_json(http, "GET", &format!("{base}/env/trajectory{}", phone_qs(args, "")), &hrefs, None, &id).await),
            "stats" => Some(mcp_http_json(http, "GET", &format!("{base}/env/stats{}", phone_qs(args, "")), &hrefs, None, &id).await),
            "reset" | "step" | "observe" => {
                let body = args.get("params").filter(|v| v.is_object()).cloned().unwrap_or_else(|| json!({}));
                Some(mcp_http_json(http, "POST", &post_url(&format!("/env/{action}")), &hrefs, Some(&body), &id).await)
            }
            _ => Some(invalid_action(Some(&json!(action)))),
        },
        "mobile_sms_send" => Some(mcp_http_json(http, "POST", &post_url("/sms/send"), &hrefs, Some(&json!({"sender": args.get("sender"), "message": args.get("message")})), &id).await),
        "mobile_sms_inbox" => {
            let extra = args.get("limit").and_then(|v| v.as_f64()).map(|n| format!("limit={}", n as i64)).unwrap_or_default();
            let url = format!("{base}/sms/inbox{}", phone_qs(args, &extra));
            Some(mcp_http_json(http, "GET", &url, &hrefs, None, &id).await)
        }
        "mobile_snapshot" => {
            if !matches!(action, "list" | "save" | "load" | "delete") { return Some(invalid_action(Some(&json!(action)))); }
            Some(mcp_http_json(http, "POST", &post_url("/snapshot"), &hrefs, Some(&json!({"action": action, "name": args.get("name")})), &id).await)
        }
        "mobile_persona" => Some(mcp_http_json(http, "POST", &post_url("/persona"), &hrefs, Some(&json!({"timezone": args.get("timezone"), "locale": args.get("locale"), "lat": args.get("lat"), "lon": args.get("lon")})), &id).await),
        "mobile_run_task" => {
            let body = json!({
                "goal": args.get("goal"), "max_steps": args.get("max_steps"), "max_attempts": args.get("max_attempts"),
                "max_no_progress": args.get("max_no_progress"), "perception": args.get("perception").and_then(|v| v.as_str()).unwrap_or("hybrid"),
                "verify": args.get("verify"), "kv_cache": args.get("kv_cache"),
            });
            Some(mcp_http_json(http, "POST", &post_url("/agent/run"), &hrefs, Some(&body), &id).await)
        }
        "mobile_verify" => Some(mcp_http_json(http, "POST", &post_url("/verify"), &hrefs, Some(args), &id).await),
        _ => Some(mcp_text_out(&id, &json!({"error": format!("unknown tool: {name}")}), true)),
    }
}

pub async fn run_mcp_stdio() {
    let gateway_url = env::var("MOBILE_SANDBOX_URL").unwrap_or_else(|_| "http://127.0.0.1:8796".into());
    let profile = env::var("MOBILE_SANDBOX_MCP_PROFILE").unwrap_or_else(|_| "core".into());
    let http = HttpPool::new();

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    tokio::task::spawn_blocking(move || {
        let stdin = std::io::stdin();
        for line in stdin.lock().lines() {
            match line {
                Ok(l) => { if tx.send(l).is_err() { break; } }
                Err(_) => break,
            }
        }
    });

    let mut stdout = std::io::stdout();
    while let Some(line) = rx.recv().await {
        if line.trim().is_empty() { continue; }
        let resp = match serde_json::from_str::<Value>(&line) {
            Ok(msg) => handle_mcp_request(&msg, &gateway_url, &profile, &http).await,
            Err(_) => Some(json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": "parse error"}})),
        };
        if let Some(r) = resp {
            if let Ok(mut s) = serde_json::to_string(&r) {
                s.push('\n');
                let _ = stdout.write_all(s.as_bytes());
                let _ = stdout.flush();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::mpsc;

    fn svec(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    fn action_payload(cmd: &VmCommand) -> &Value {
        match &cmd.kind {
            VmKind::Action { payload, .. } => payload,
            other => panic!("expected Action, got {other:?}"),
        }
    }

    #[test]
    fn parse_tap_target_coords_and_norm() {
        let c = parse_vm_args(&svec(&["tap", "android-u1", "Search Settings"])).unwrap();
        let p = action_payload(&c);
        assert_eq!(p["action"], "tap");
        assert_eq!(p["target"], "Search Settings");
        assert!(p.get("x").is_none());

        let c = parse_vm_args(&svec(&["tap", "android-u1", "270", "202"])).unwrap();
        let p = action_payload(&c);
        assert_eq!(p["x"], 270.0);
        assert_eq!(p["y"], 202.0);
        assert!(p.get("target").is_none());

        let c = parse_vm_args(&svec(&["tap", "android-u1", "500", "1000", "--norm", "--observe", "diff", "--settle-ms", "150"])).unwrap();
        let p = action_payload(&c);
        assert_eq!(p["coord_space"], "norm1000");
        assert_eq!(p["observe"], "diff");
        assert_eq!(p["settle_ms"], 150.0);

        let c = parse_vm_args(&svec(&["tap", "android-u1", "--x", "12", "--y", "34"])).unwrap();
        let p = action_payload(&c);
        assert_eq!(p["x"], 12.0);
        assert_eq!(p["y"], 34.0);
    }

    #[test]
    fn parse_location_negative_lat_lon() {
        let c = parse_vm_args(&svec(&["location", "ios-1", "-33.8688", "-151.2093"])).unwrap();
        let p = action_payload(&c);
        assert_eq!(p["action"], "location");
        assert_eq!(p["lat"], -33.8688);
        assert_eq!(p["lon"], -151.2093);

        let err = parse_vm_args(&svec(&["location", "ios-1", "abc", "0"])).unwrap_err();
        assert!(err.contains("location"));
    }

    #[test]
    fn parse_click_observe_and_variants() {
        let c = parse_vm_args(&svec(&["click", "win11-21", "@e5", "--observe", "diff"])).unwrap();
        let p = action_payload(&c);
        assert_eq!(p["action"], "click");
        assert_eq!(p["target"], "@e5");
        assert_eq!(p["observe"], "diff");

        let c = parse_vm_args(&svec(&["click", "win11-21", "10", "20", "--double"])).unwrap();
        assert_eq!(action_payload(&c)["action"], "double_click");
        let c = parse_vm_args(&svec(&["right-click", "win11-21", "10", "20"])).unwrap();
        assert_eq!(action_payload(&c)["action"], "right_click");
    }

    #[test]
    fn parse_launch_url_and_gateway_exclusion() {
        let c = parse_vm_args(&svec(&["launch", "android-a1", "--url", "https://example.com/a?x=1", "--url", "http://custom:1234"])).unwrap();
        // Last --url wins as flag value; url also excluded from gateway URL resolution on launch.
        assert_eq!(c.transport.url, "http://127.0.0.1:8796");
        assert_eq!(action_payload(&c)["url"], "http://custom:1234");

        let c = parse_vm_args(&svec(&["launch", "android-a1", "https://foo.bar", "--gateway", "http://gw:9000/"])).unwrap();
        assert_eq!(c.transport.url, "http://gw:9000");
        assert_eq!(action_payload(&c)["url"], "https://foo.bar");

        let c = parse_vm_args(&svec(&["launch", "android-a1", "com.foo.app"])).unwrap();
        assert_eq!(action_payload(&c)["package"], "com.foo.app");
        assert_eq!(action_payload(&c)["bundle_id"], "com.foo.app");
    }

    #[test]
    fn parse_verify_multiple_ui_and_forbid() {
        let c = parse_vm_args(&svec(&[
            "verify", "linux-11", "--foreground", "Settings", "--ui", "Wi-Fi", "--ui=Bluetooth",
            "--forbid", "Crash", "--forbid", "ANR", "--clipboard", "ok", "--before-hash", "abcd", "--allow-crash",
        ])).unwrap();
        let p = action_payload(&c);
        assert_eq!(p["expected_foreground"], "Settings");
        assert_eq!(p["expected_ui_text"], json!(["Wi-Fi", "Bluetooth"]));
        assert_eq!(p["forbidden_ui_text"], json!(["Crash", "ANR"]));
        assert_eq!(p["expected_clipboard"], "ok");
        assert_eq!(p["before_frame_hash"], "abcd");
        assert_eq!(p["require_no_crash"], false);
    }

    async fn spawn_mock_server<F>(handler: F) -> (String, mpsc::UnboundedReceiver<String>)
    where
        F: Fn(&str) -> (u16, Vec<(String, String)>, Vec<u8>) + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = mpsc::unbounded_channel::<String>();
        let handler = std::sync::Arc::new(handler);
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else { break };
                let tx = tx.clone();
                let handler = handler.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    loop {
                        let n = match stream.read(&mut chunk).await { Ok(n) if n > 0 => n, _ => break };
                        buf.extend_from_slice(&chunk[..n]);
                        let text = String::from_utf8_lossy(&buf);
                        if let Some(idx) = text.find("\r\n\r\n") {
                            let cl = text[..idx].lines().find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                if k.eq_ignore_ascii_case("content-length") { v.trim().parse::<usize>().ok() } else { None }
                            }).unwrap_or(0);
                            if buf.len() >= idx + 4 + cl { break; }
                        }
                    }
                    let req_text = String::from_utf8_lossy(&buf).into_owned();
                    let first_line = req_text.lines().next().unwrap_or("").to_string();
                    let _ = tx.send(req_text);
                    let (status, extra_hdrs, body) = handler(&first_line);
                    let reason = match status { 200 => "OK", 404 => "Not Found", 500 => "Internal Server Error", _ => "Status" };
                    let mut resp = format!("HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n", body.len());
                    for (k, v) in extra_hdrs { resp.push_str(&format!("{k}: {v}\r\n")); }
                    resp.push_str("\r\n");
                    let mut out = resp.into_bytes();
                    out.extend_from_slice(&body);
                    let _ = stream.write_all(&out).await;
                    let _ = stream.flush().await;
                });
            }
        });
        (format!("http://{addr}"), rx)
    }

    fn tool_call(id: i64, name: &str, args: Value) -> Value {
        json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": name, "arguments": args}})
    }

    #[tokio::test]
    async fn mcp_initialize_ping_and_profiles() {
        let http = HttpPool::new();
        let init = handle_mcp_request(&json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}), "http://127.0.0.1:1", "core", &http).await.unwrap();
        assert_eq!(init["result"]["protocolVersion"], "2024-11-05");
        assert_eq!(init["result"]["serverInfo"]["name"], "mobile-sandbox-mcp");
        assert_eq!(init["result"]["serverInfo"]["version"], json!(types::VERSION));

        let ping = handle_mcp_request(&json!({"jsonrpc": "2.0", "id": 2, "method": "ping"}), "http://127.0.0.1:1", "core", &http).await.unwrap();
        assert_eq!(ping["result"], json!({}));

        let notif = handle_mcp_request(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}), "http://127.0.0.1:1", "core", &http).await;
        assert!(notif.is_none());

        let core = handle_mcp_request(&json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}), "http://127.0.0.1:1", "core", &http).await.unwrap();
        assert_eq!(core["result"]["tools"].as_array().unwrap().len(), 3);
        assert_eq!(core["result"]["tools"][0]["name"], "sandbox_vm_fleet");
        let ctrl_props = &core["result"]["tools"][1]["inputSchema"]["properties"];
        assert!(ctrl_props.get("scope").is_some() && ctrl_props.get("limit").is_some() && ctrl_props.get("filter").is_some());

        let parsed_ps = parse_vm_args(&["processes", "linux-11", "--filter", "chromium", "--limit", "5"].into_iter().map(String::from).collect::<Vec<_>>()).unwrap();
        match parsed_ps.kind {
            VmKind::Action { slot, payload, .. } => {
                assert_eq!(slot, "linux-11");
                assert_eq!(payload["action"], "processes");
                assert_eq!(payload["filter"], "chromium");
                assert_eq!(payload["lines"], 5.0);
            }
            other => panic!("unexpected kind: {other:?}"),
        }
        let parsed_apps = parse_vm_args(&["apps", "ios-1", "--scope", "third-party", "--filter", "demo", "--lines", "3"].into_iter().map(String::from).collect::<Vec<_>>()).unwrap();
        match parsed_apps.kind {
            VmKind::Action { slot, payload, .. } => {
                assert_eq!(slot, "ios-1");
                assert_eq!(payload["scope"], "third-party");
                assert_eq!(payload["filter"], "demo");
                assert_eq!(payload["lines"], 3.0);
            }
            other => panic!("unexpected kind: {other:?}"),
        }

        let android = handle_mcp_request(&json!({"jsonrpc": "2.0", "id": 4, "method": "tools/list"}), "http://127.0.0.1:1", "android", &http).await.unwrap();
        assert_eq!(android["result"]["tools"].as_array().unwrap().len(), 8);
        let names: Vec<&str> = android["result"]["tools"].as_array().unwrap().iter().filter_map(|t| t["name"].as_str()).collect();
        assert!(names.contains(&"mobile_device") && names.contains(&"mobile_notifications"));
        assert!(!names.contains(&"mobile_verify") && !names.contains(&"mobile_snapshot"));
        let full = handle_mcp_request(&json!({"jsonrpc": "2.0", "id": 5, "method": "tools/list"}), "http://127.0.0.1:1", "full", &http).await.unwrap();
        assert_eq!(full["result"]["tools"].as_array().unwrap().len(), 21);
        assert_eq!(run_vm_cli(&["status".into(), "--direct".into()]).await, 2);
    }

    #[tokio::test]
    async fn mcp_fleet_control_errors_and_screenshot_against_mock() {
        let png_bytes = vec![0x89, b'P', b'N', b'G', 1, 2, 3, 4];
        let png_clone = png_bytes.clone();
        let (gw, mut rx) = spawn_mock_server(move |line| {
            if line.contains("/vms?") || line.starts_with("GET /vms ") {
                (200, vec![], br#"{"ok":true,"total":1}"#.to_vec())
            } else if line.contains("/vms/frame.png") {
                let mut hdrs = vec![
                    ("Content-Type".to_string(), "image/png".to_string()),
                    ("X-Frame-Width".to_string(), "720".to_string()),
                    ("X-Frame-Height".to_string(), "1280".to_string()),
                    ("X-Frame-Hash".to_string(), "hash123".to_string()),
                    ("X-Frame-Som".to_string(), "1".to_string()),
                    ("X-Viewport-Width".to_string(), "1080".to_string()),
                    ("X-Viewport-Height".to_string(), "1920".to_string()),
                    ("X-Viewport-Unit".to_string(), "px".to_string()),
                ];
                (200, hdrs.drain(..).collect(), png_clone.clone())
            } else if line.contains("/vms/action") {
                (200, vec![], br#"{"ok":false,"error":"boom"}"#.to_vec())
            } else {
                (404, vec![], br#"{"ok":false,"error":"not_found"}"#.to_vec())
            }
        }).await;

        let http = HttpPool::new();
        // Fleet status
        let r = handle_mcp_request(&tool_call(10, "sandbox_vm_fleet", json!({"action": "status"})), &gw, "core", &http).await.unwrap();
        assert_eq!(r["result"]["isError"], false);
        let text = r["result"]["content"][0]["text"].as_str().unwrap();
        let parsed: Value = serde_json::from_str(text).unwrap();
        assert_eq!(parsed["total"], 1);
        let req_log = rx.recv().await.unwrap();
        assert!(req_log.starts_with("GET /vms "));

        // Control action returning ok:false -> isError:true
        let r = handle_mcp_request(&tool_call(11, "sandbox_vm_control", json!({"slot": "android-a1", "action": "tap", "x": 10, "y": 20})), &gw, "core", &http).await.unwrap();
        assert_eq!(r["result"]["isError"], true);
        let req_log = rx.recv().await.unwrap();
        assert!(req_log.starts_with("POST /vms/action "));
        assert!(req_log.contains("\"slot\":\"android-a1\""));

        // Screenshot returns image block + metadata text block
        let r = handle_mcp_request(&tool_call(12, "sandbox_vm_control", json!({"slot": "android-a1", "action": "screenshot", "som": true})), &gw, "core", &http).await.unwrap();
        assert_eq!(r["result"]["isError"], false);
        let content = r["result"]["content"].as_array().unwrap();
        assert_eq!(content.len(), 2);
        assert_eq!(content[0]["type"], "image");
        assert_eq!(content[0]["mimeType"], "image/png");
        assert_eq!(content[0]["data"], json!(base64::engine::general_purpose::STANDARD.encode(&png_bytes)));
        let meta: Value = serde_json::from_str(content[1]["text"].as_str().unwrap()).unwrap();
        assert_eq!(meta["width"], 720);
        assert_eq!(meta["frame_hash"], "hash123");
        assert_eq!(meta["som"], true);
        assert_eq!(meta["viewport"]["width"], 1080);
        let _ = rx.recv().await.unwrap();

        // tools/call works even for profile-hidden tools
        let r = handle_mcp_request(&tool_call(13, "mobile_sms_inbox", json!({"limit": 5})), &gw, "core", &http).await.unwrap();
        assert_eq!(r["result"]["isError"], true); // mock returns 404
        assert!(rx.recv().await.unwrap().starts_with("GET /sms/inbox?limit=5"));
    }
}
