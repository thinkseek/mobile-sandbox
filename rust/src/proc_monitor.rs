#![allow(dead_code)]

use crate::cairn_verified::{
    mobile_sandbox_decide_lease_access, mobile_sandbox_decide_lease_claim,
    mobile_sandbox_decide_lease_release, mobile_sandbox_sample_cpu_pct_tenths,
    MobileSandboxCpuSampleAction, MobileSandboxCpuSampleReq, MobileSandboxLeaseAccessDecision,
    MobileSandboxLeaseClaimStatus, MobileSandboxLeaseReleaseDecision,
};
use crate::types::{now_iso, now_ms, ApiError, FleetConfig, FleetStatusReport, Lease};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const DEFAULT_CLK_TCK: u64 = 100;
const DEFAULT_PAGE_SIZE: u64 = 4096;
const MIN_CPU_SAMPLE_WINDOW_MS: u64 = 200;

// ---------------------------------------------------------------------------
// Zero-fork /proc process scanner
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProcStat {
    pub pid: u32,
    pub ppid: u32,
    /// utime + stime in clock ticks (USER_HZ, typically 100/sec).
    pub ticks: u64,
    /// Resident set size in pages.
    pub rss_pages: u64,
}

#[derive(Debug, Clone)]
pub struct ProcSnapshot {
    pub procs: HashMap<u32, ProcStat>,
    pub clk_tck: u64,
    pub page_size: u64,
    /// Wall-clock timestamp captured immediately when `/proc` scanning finished.
    pub sampled_at_ms: u64,
}

impl ProcSnapshot {
    pub fn scan() -> Self {
        Self::scan_from_proc(&PathBuf::from("/proc"))
    }

    pub fn scan_from_proc(proc_root: &Path) -> Self {
        let mut procs = HashMap::new();
        if let Ok(entries) = fs::read_dir(proc_root) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(name) = name.to_str() else { continue };
                let Ok(pid) = name.parse::<u32>() else { continue };
                let stat_path = proc_root.join(name).join("stat");
                let Ok(raw) = fs::read_to_string(&stat_path) else { continue };
                if let Some(mut st) = parse_proc_stat(&raw) {
                    // Trust the directory pid if the stat file disagreed.
                    st.pid = pid;
                    procs.insert(pid, st);
                }
            }
        }
        Self {
            procs,
            clk_tck: DEFAULT_CLK_TCK,
            page_size: detect_page_size(),
            sampled_at_ms: now_ms(),
        }
    }
}

/// Parse one `/proc/<pid>/stat` line.
pub fn parse_proc_stat(raw: &str) -> Option<ProcStat> {
    let open = raw.find('(')?;
    let pid: u32 = raw[..open].trim().parse().ok()?;
    let close = raw.rfind(')')?;
    if close <= open {
        return None;
    }
    let rest = raw.get(close + 1..)?;
    let fields: Vec<&str> = rest.split_whitespace().collect();
    // Field 3 (state) is index 0 after "comm) "; rss is field 24 -> index 21.
    if fields.len() < 22 {
        return None;
    }
    let ppid: u32 = fields[1].parse().ok()?;
    let utime: u64 = fields[11].parse().ok()?;
    let stime: u64 = fields[12].parse().ok()?;
    let rss: i64 = fields[21].parse().unwrap_or(0);
    let rss_pages = if rss > 0 { rss as u64 } else { 0 };
    Some(ProcStat {
        pid,
        ppid,
        ticks: utime.saturating_add(stime),
        rss_pages,
    })
}

fn detect_page_size() -> u64 {
    // AT_PAGESZ = 6 in the auxv key/value pairs.
    if let Ok(bytes) = fs::read("/proc/self/auxv") {
        let word = std::mem::size_of::<usize>();
        let mut i = 0usize;
        while i + word * 2 <= bytes.len() {
            let key = usize::from_ne_bytes(bytes[i..i + word].try_into().unwrap());
            let val = usize::from_ne_bytes(bytes[i + word..i + word * 2].try_into().unwrap());
            if key == 0 {
                break;
            }
            if key == 6 && val > 0 {
                return val as u64;
            }
            i += word * 2;
        }
    }
    DEFAULT_PAGE_SIZE
}

pub fn collect_tree_pids(snap: &ProcSnapshot, root_pid: u32) -> HashSet<u32> {
    let mut pids = HashSet::new();
    if root_pid == 0 {
        return pids;
    }
    pids.insert(root_pid);
    let mut changed = true;
    while changed {
        changed = false;
        for st in snap.procs.values() {
            if pids.contains(&st.ppid) && !pids.contains(&st.pid) {
                pids.insert(st.pid);
                changed = true;
            }
        }
    }
    pids
}

#[derive(Debug, Default)]
pub struct ProcCpuTracker {
    samples: Mutex<HashMap<String, (u64, u64, i32)>>,
}

impl ProcCpuTracker {
    pub fn new() -> Self {
        Self {
            samples: Mutex::new(HashMap::new()),
        }
    }

    /// Returns `(instant_cpu_pct, ram_mib)` for the process tree rooted at `root_pid`.
    /// Preserves the prior baseline and last stable percentage on out-of-order snapshots
    /// or sub-200ms refresh bursts so 100Hz tick quantization never spikes into false BUSY.
    pub fn sample_tree_stats(
        &self,
        snap: &ProcSnapshot,
        key: &str,
        root_pid: u32,
        now_ms: u64,
    ) -> (f64, u64) {
        if root_pid == 0 {
            return (0.0, 0);
        }
        let pids = collect_tree_pids(snap, root_pid);
        let mut total_ticks = 0u64;
        let mut total_rss_pages = 0u64;
        let mut found_any = false;
        for pid in &pids {
            if let Some(st) = snap.procs.get(pid) {
                total_ticks = total_ticks.saturating_add(st.ticks);
                total_rss_pages = total_rss_pages.saturating_add(st.rss_pages);
                found_any = true;
            }
        }
        if !found_any {
            return (0.0, 0);
        }
        let page_size = if snap.page_size > 0 {
            snap.page_size
        } else {
            DEFAULT_PAGE_SIZE
        };
        let ram_mib =
            ((total_rss_pages as f64 * page_size as f64) / (1024.0 * 1024.0)).round() as u64;

        let mut map = self.samples.lock().unwrap_or_else(|e| e.into_inner());
        let prev = map.get(key).copied();
        let clk_tck = if snap.clk_tck > 0 {
            snap.clk_tck
        } else {
            DEFAULT_CLK_TCK
        };
        let res = mobile_sandbox_sample_cpu_pct_tenths(MobileSandboxCpuSampleReq {
            has_prev: prev.is_some(),
            prev_ticks: prev.map_or(0, |(t, _, _)| t.min(i64::MAX as u64) as i64),
            prev_ts_ms: prev.map_or(0, |(_, ts, _)| ts.min(i64::MAX as u64) as i64),
            prev_pct_tenths: prev.map_or(0, |(_, _, p)| p),
            cur_ticks: total_ticks.min(i64::MAX as u64) as i64,
            cur_ts_ms: now_ms.min(i64::MAX as u64) as i64,
            clk_tck: clk_tck.min(i64::MAX as u64) as i64,
            min_window_ms: MIN_CPU_SAMPLE_WINDOW_MS as i64,
        });
        match res.action {
            MobileSandboxCpuSampleAction::InitBaseline
            | MobileSandboxCpuSampleAction::ResetRollback
            | MobileSandboxCpuSampleAction::UpdateSample => {
                map.insert(key.to_string(), (total_ticks, now_ms, res.pct_tenths));
            }
            MobileSandboxCpuSampleAction::KeepPrevious => {}
        }
        let pct = f64::from(res.pct_tenths) / 10.0;
        (pct, ram_mib)
    }
}

// ---------------------------------------------------------------------------
// Zero-fork /proc/net/tcp{,6} established loopback connection counter
// ---------------------------------------------------------------------------

const TCP4_LOOPBACK: &str = "0100007F";
// ::1 in /proc/net/tcp6 (four 32-bit little-endian words).
const TCP6_LOOPBACK: &str = "00000000000000000000000001000000";
// ::ffff:127.0.0.1
const TCP6_LOOPBACK_MAPPED: &str = "0000000000000000FFFF00000100007F";

fn is_loopback_hex(addr: &str, v6: bool) -> bool {
    if !v6 {
        addr.eq_ignore_ascii_case(TCP4_LOOPBACK)
    } else {
        addr.eq_ignore_ascii_case(TCP6_LOOPBACK) || addr.eq_ignore_ascii_case(TCP6_LOOPBACK_MAPPED)
    }
}

fn accumulate_tcp_table(
    content: &str,
    v6: bool,
    ignored_inodes: &HashSet<u64>,
    out: &mut HashMap<u16, u32>,
) {
    let mut rows: Vec<(u16, u16, bool)> = Vec::new();
    let mut self_pairs: HashSet<(u16, u16)> = HashSet::new();
    for line in content.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        // sl local_address rem_address st tx:rx tr:when retrnsmt uid timeout inode ...
        if fields.len() < 10 || fields[3] != "01" {
            continue;
        }
        let Some((l_addr, l_port_hex)) = fields[1].rsplit_once(':') else { continue };
        let Some((r_addr, r_port_hex)) = fields[2].rsplit_once(':') else { continue };
        if !is_loopback_hex(l_addr, v6) {
            continue;
        }
        let Ok(l_port) = u16::from_str_radix(l_port_hex, 16) else { continue };
        let Ok(r_port) = u16::from_str_radix(r_port_hex, 16) else { continue };
        let r_is_loopback = is_loopback_hex(r_addr, v6);
        let inode: u64 = fields[9].parse().unwrap_or(0);
        if inode != 0 && ignored_inodes.contains(&inode) {
            if r_is_loopback {
                self_pairs.insert((l_port, r_port));
                self_pairs.insert((r_port, l_port));
            }
            continue;
        }
        rows.push((l_port, r_port, r_is_loopback));
    }
    for (l_port, r_port, r_is_loopback) in rows {
        if r_is_loopback && self_pairs.contains(&(l_port, r_port)) {
            continue;
        }
        *out.entry(l_port).or_insert(0) += 1;
    }
}

/// Parse a `/proc/net/tcp` or `/proc/net/tcp6` table into per-local-port ESTABLISHED loopback counts.
pub fn parse_proc_net_tcp(
    content: &str,
    v6: bool,
    ignored_inodes: &HashSet<u64>,
) -> HashMap<u16, u32> {
    let mut out = HashMap::new();
    accumulate_tcp_table(content, v6, ignored_inodes, &mut out);
    out
}

pub fn count_loopback_established(ignored_inodes: &HashSet<u64>) -> HashMap<u16, u32> {
    let mut out = HashMap::new();
    if let Ok(content) = fs::read_to_string("/proc/net/tcp") {
        accumulate_tcp_table(&content, false, ignored_inodes, &mut out);
    }
    if let Ok(content) = fs::read_to_string("/proc/net/tcp6") {
        accumulate_tcp_table(&content, true, ignored_inodes, &mut out);
    }
    out
}

fn collect_fd_socket_inodes(fd_dir: &Path, inodes: &mut HashSet<u64>) {
    if let Ok(entries) = fs::read_dir(fd_dir) {
        for entry in entries.flatten() {
            let Ok(target) = fs::read_link(entry.path()) else { continue };
            let s = target.to_string_lossy();
            if let Some(rest) = s.strip_prefix("socket:[") {
                if let Some(num) = rest.strip_suffix(']') {
                    if let Ok(inode) = num.parse::<u64>() {
                        inodes.insert(inode);
                    }
                }
            }
        }
    }
}

pub fn collect_self_socket_inodes() -> HashSet<u64> {
    let mut inodes = HashSet::new();
    collect_fd_socket_inodes(Path::new("/proc/self/fd"), &mut inodes);
    inodes
}

/// Collect socket inodes belonging to this process plus local `qemu-system*` processes
/// (matching `vm_fleet.mjs` `parseEstablishedCounts`, so emulator self-loopback gRPC sockets
/// are not miscounted as external busy clients).
pub fn collect_ignored_socket_inodes(snap: &ProcSnapshot) -> HashSet<u64> {
    let mut inodes = collect_self_socket_inodes();
    for &pid in snap.procs.keys() {
        let comm_path = format!("/proc/{pid}/comm");
        if let Ok(comm) = fs::read_to_string(&comm_path) {
            if comm.trim().starts_with("qemu-system") {
                collect_fd_socket_inodes(Path::new(&format!("/proc/{pid}/fd")), &mut inodes);
            }
        }
    }
    inodes
}

// ---------------------------------------------------------------------------
// Hardened atomic 0600 lease store
// ---------------------------------------------------------------------------

fn corrupt_leases_err() -> ApiError {
    ApiError::new(500, "leases_corrupt", "corrupt VM leases file")
}

pub fn load_leases(
    path: &Path,
    now_ms: u64,
    strict: bool,
) -> Result<HashMap<String, Lease>, ApiError> {
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(HashMap::new()),
        Err(e) => {
            if strict {
                return Err(ApiError::new(
                    500,
                    "leases_corrupt",
                    format!("failed to read VM leases file: {e}"),
                ));
            }
            return Ok(HashMap::new());
        }
    };
    let value: Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(_) => {
            if strict {
                return Err(corrupt_leases_err());
            }
            return Ok(HashMap::new());
        }
    };
    let Some(obj) = value.as_object() else {
        if strict {
            return Err(corrupt_leases_err());
        }
        return Ok(HashMap::new());
    };
    let mut out = HashMap::new();
    for (k, v) in obj {
        let lease: Lease = match serde_json::from_value(v.clone()) {
            Ok(l) => l,
            Err(_) => {
                if strict {
                    return Err(corrupt_leases_err());
                }
                continue;
            }
        };
        if lease.expires_at_ms > now_ms {
            out.insert(k.clone(), lease);
        }
    }
    Ok(out)
}

pub fn save_leases_atomic(
    path: &Path,
    leases: &HashMap<String, Lease>,
) -> Result<(), ApiError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| ApiError::internal(format!("mkdir leases dir failed: {e}")))?;
        }
    }
    let body = serde_json::to_string_pretty(leases)
        .map_err(|e| ApiError::internal(format!("serialize leases failed: {e}")))?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = PathBuf::from(format!(
        "{}.{}.{}.tmp",
        path.to_string_lossy(),
        std::process::id(),
        nanos
    ));
    let write_result = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.set_permissions(fs::Permissions::from_mode(0o600))?;
        f.write_all(body.as_bytes())?;
        f.write_all(b"\n")?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_result {
        let _ = fs::remove_file(&tmp);
        return Err(ApiError::internal(format!("write leases temp file failed: {e}")));
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(ApiError::internal(format!("rename leases file failed: {e}")));
    }
    Ok(())
}

struct LeaseLockGuard(PathBuf);

impl Drop for LeaseLockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn acquire_lease_lock(leases_file: &Path) -> Result<LeaseLockGuard, ApiError> {
    if let Some(parent) = leases_file.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| ApiError::internal(format!("mkdir leases dir failed: {e}")))?;
        }
    }
    let lock_path = PathBuf::from(format!("{}.lock", leases_file.to_string_lossy()));
    let deadline = Instant::now() + Duration::from_millis(3000);
    loop {
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&lock_path)
        {
            Ok(mut f) => {
                let _ = writeln!(f, "{}", std::process::id());
                return Ok(LeaseLockGuard(lock_path));
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                if let Ok(md) = fs::metadata(&lock_path) {
                    if let Ok(modified) = md.modified() {
                        if let Ok(age) = SystemTime::now().duration_since(modified) {
                            if age > Duration::from_secs(15) {
                                let _ = fs::remove_file(&lock_path);
                            }
                        }
                    }
                }
                if Instant::now() > deadline {
                    return Err(ApiError::internal(
                        "timed out acquiring VM fleet lease lock",
                    ));
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                return Err(ApiError::internal(format!(
                    "acquire lease lock failed: {e}"
                )));
            }
        }
    }
}

fn slot_claimed_err(slot: &str, lease: &Lease) -> ApiError {
    ApiError::conflict("slot_claimed", format!("slot {slot} is currently claimed"))
        .with_extra(json!({
            "slot": slot,
            "owner": lease.by,
            "purpose": lease.purpose,
            "expires_at_ms": lease.expires_at_ms,
        }))
}

pub fn claim_slot(
    cfg: &FleetConfig,
    slot: &str,
    by: &str,
    purpose: Option<&str>,
    ttl_min: Option<f64>,
    force: bool,
) -> Result<Lease, ApiError> {
    let clean_slot = slot.trim();
    let known = cfg.known_slots();
    if !known.iter().any(|s| s == clean_slot) {
        return Err(ApiError::not_found(
            "unknown_slot",
            format!("unknown slot: {clean_slot}"),
        ));
    }
    let clean_by = by.trim();
    if clean_by.is_empty() {
        return Err(ApiError::bad_request("missing_owner", "slot claim requires --by <owner>"));
    }
    let ttl_raw = match ttl_min {
        None => 120.0,
        Some(v) => {
            if !v.is_finite() || v <= 0.0 {
                0.0
            } else {
                v
            }
        }
    };
    let ttl_i32 = if ttl_raw <= 0.0 {
        0
    } else {
        ttl_raw.ceil().min(i32::MAX as f64) as i32
    };
    let clean_purpose: String = purpose
        .unwrap_or("")
        .chars()
        .take(160)
        .collect::<String>();
    let clean_purpose = if clean_purpose.is_empty() {
        "testing".to_string()
    } else {
        clean_purpose
    };

    let leases_file = PathBuf::from(&cfg.leases_file);
    let _guard = acquire_lease_lock(&leases_file)?;
    let now = now_ms();
    let mut data = load_leases(&leases_file, now, true)?;
    let cur = data.get(clean_slot);
    let decision = mobile_sandbox_decide_lease_claim(
        cur.is_some(),
        cur.is_some_and(|c| c.by == clean_by),
        force,
        ttl_i32,
    );
    match decision.status {
        MobileSandboxLeaseClaimStatus::RejectInvalidTtl => {
            return Err(ApiError::bad_request(
                "invalid_ttl",
                "ttl_min must be a positive number",
            ));
        }
        MobileSandboxLeaseClaimStatus::RejectClaimed => {
            return Err(slot_claimed_err(clean_slot, cur.expect("existing lease")));
        }
        MobileSandboxLeaseClaimStatus::AllowClaim => {}
    }
    let ttl = ttl_raw.min(decision.clamped_ttl_min as f64);
    let lease = Lease {
        slot: clean_slot.to_string(),
        by: clean_by.to_string(),
        purpose: clean_purpose,
        since: now_iso(),
        expires_at_ms: now + (ttl * 60_000.0) as u64,
    };
    data.insert(clean_slot.to_string(), lease.clone());
    save_leases_atomic(&leases_file, &data)?;
    Ok(lease)
}

pub fn release_slot(
    cfg: &FleetConfig,
    slot: &str,
    by: &str,
    force: bool,
) -> Result<Value, ApiError> {
    let clean_slot = slot.trim();
    let known = cfg.known_slots();
    if !known.iter().any(|s| s == clean_slot) {
        return Err(ApiError::not_found(
            "unknown_slot",
            format!("unknown slot: {clean_slot}"),
        ));
    }
    let clean_by = by.trim();
    let leases_file = PathBuf::from(&cfg.leases_file);
    let _guard = acquire_lease_lock(&leases_file)?;
    let now = now_ms();
    let mut data = load_leases(&leases_file, now, true)?;
    let cur = data.get(clean_slot).cloned();
    match mobile_sandbox_decide_lease_release(
        cur.is_some(),
        !clean_by.is_empty(),
        cur.as_ref().is_some_and(|c| c.by == clean_by),
        force,
    ) {
        MobileSandboxLeaseReleaseDecision::RejectOwnerRequired => {
            return Err(ApiError::conflict(
                "lease_owner_required",
                "release requires --by <owner> or --force",
            ));
        }
        MobileSandboxLeaseReleaseDecision::AlreadyFree => {
            return Ok(json!({
                "ok": true,
                "status": 200,
                "slot": clean_slot,
                "released": false,
                "already_free": true,
            }));
        }
        MobileSandboxLeaseReleaseDecision::RejectOwnerMismatch => {
            return Err(slot_claimed_err(clean_slot, &cur.expect("existing lease")));
        }
        MobileSandboxLeaseReleaseDecision::Release => {}
    }
    data.remove(clean_slot);
    save_leases_atomic(&leases_file, &data)?;
    Ok(json!({
        "ok": true,
        "status": 200,
        "slot": clean_slot,
        "released": true,
    }))
}

pub fn check_lease_access(cfg: &FleetConfig, slot: &str, owner: &str) -> Result<(), ApiError> {
    let clean_slot = slot.trim();
    if clean_slot.is_empty() {
        return Ok(());
    }
    let leases_file = PathBuf::from(&cfg.leases_file);
    let leases = load_leases(&leases_file, now_ms(), true)?;
    let cur = leases.get(clean_slot);
    let clean_owner = owner.trim();
    match mobile_sandbox_decide_lease_access(
        cur.is_some(),
        !clean_owner.is_empty(),
        cur.is_some_and(|c| c.by == clean_owner),
    ) {
        MobileSandboxLeaseAccessDecision::AllowAccess => Ok(()),
        MobileSandboxLeaseAccessDecision::DenyClaimed => {
            Err(slot_claimed_err(clean_slot, cur.expect("existing lease")))
        }
    }
}

pub fn overlay_leases(report: &mut FleetStatusReport, leases_file: &Path) {
    let leases = load_leases(leases_file, now_ms(), false).unwrap_or_default();
    for slot in &mut report.slots {
        let lease = leases.get(&slot.slot).cloned();
        if let Some(ref l) = lease {
            slot.usage = format!("IN_USE({}: {})", l.by, l.purpose);
        }
        slot.lease = lease;
    }
}

// ---------------------------------------------------------------------------
// Fleet table formatter (matches formatFleetTable in src/vm_fleet.mjs)
// ---------------------------------------------------------------------------

fn truncate_chars(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

pub fn format_fleet_table(report: &FleetStatusReport) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "5-Platform VM Fleet @ {} (total={}, leases={})",
        report.timestamp, report.total, report.leases_file
    ));
    let hdr = format!(
        "{:<13} {:<11} {:<24} {:<10} {:>5} {:>7} {:<26} ENDPOINT",
        "SLOT", "HOST", "OS", "STATE", "CPU%", "RAM_MB", "USAGE / OWNER"
    );
    lines.push(hdr.clone());
    lines.push("-".repeat(hdr.chars().count()));

    for r in &report.slots {
        let cpu = if r.cpu_pct != 0.0 || r.ram_mib != 0 {
            format!("{:.1}", r.cpu_pct)
        } else {
            "-".to_string()
        };
        let ram = if r.ram_mib != 0 {
            r.ram_mib.to_string()
        } else {
            "-".to_string()
        };
        lines.push(format!(
            "{:<13} {:<11} {:<24} {:<10} {:>5} {:>7} {:<26} {}",
            truncate_chars(&r.slot, 13),
            truncate_chars(&r.host, 11),
            truncate_chars(&r.os, 24),
            truncate_chars(&r.state, 10),
            cpu,
            ram,
            truncate_chars(&r.usage, 26),
            r.endpoint
        ));
    }
    lines.join("\n")
}

// ---------------------------------------------------------------------------
// systemd unit batch query + qemu.pid reader
// ---------------------------------------------------------------------------

fn parse_systemd_batch(
    stdout: &str,
    unit_names: &[String],
) -> HashMap<String, (String, u32)> {
    let mut out = HashMap::new();
    let mut blocks: Vec<Vec<&str>> = Vec::new();
    let mut cur: Vec<&str> = Vec::new();
    for line in stdout.trim().lines() {
        if line.trim().is_empty() {
            if !cur.is_empty() {
                blocks.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(line);
        }
    }
    if !cur.is_empty() {
        blocks.push(cur);
    }
    for (i, block) in blocks.iter().enumerate() {
        let mut kv: HashMap<&str, &str> = HashMap::new();
        for line in block {
            if let Some(eq) = line.find('=') {
                if eq > 0 {
                    let k = line[..eq].trim();
                    let v = line[eq + 1..].trim();
                    kv.insert(k, v);
                }
            }
        }
        let id = kv
            .get("Id")
            .copied()
            .filter(|s| !s.is_empty())
            .or_else(|| unit_names.get(i).map(|s| s.as_str()));
        let Some(id) = id else { continue };
        let state = kv
            .get("ActiveState")
            .copied()
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown")
            .to_string();
        let pid = kv
            .get("MainPID")
            .and_then(|s| s.parse::<i64>().ok())
            .filter(|p| *p > 0)
            .map(|p| p as u32)
            .unwrap_or(0);
        out.insert(id.to_string(), (state, pid));
    }
    out
}

pub fn query_systemd_units(units: &[String]) -> HashMap<String, (String, u32)> {
    if units.is_empty() {
        return HashMap::new();
    }
    let mut cmd = Command::new("systemctl");
    cmd.arg("--user").arg("show");
    for u in units {
        cmd.arg(u);
    }
    cmd.arg("-p")
        .arg("Id")
        .arg("-p")
        .arg("ActiveState")
        .arg("-p")
        .arg("MainPID");
    match cmd.output() {
        Ok(output) => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            parse_systemd_batch(&stdout, units)
        }
        Err(_) => HashMap::new(),
    }
}

pub fn read_qemu_pid(inst_dir: &Path) -> Option<u32> {
    let raw = fs::read_to_string(inst_dir.join("qemu.pid")).ok()?;
    let pid: u32 = raw.trim().parse().ok()?;
    if pid > 0 {
        Some(pid)
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{
        AndroidProdSlot, Arm64RemoteConfig, LinuxVmConfig, SlotStatus, X86SimHostConfig,
    };
    use std::os::unix::fs::MetadataExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_dir(tag: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "proc_monitor_{tag}_{}_{}_{}",
            std::process::id(),
            n,
            nanos
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn test_config(leases_file: &Path) -> FleetConfig {
        FleetConfig {
            host_name: "host".into(),
            ssh_user: "user".into(),
            win_ssh_user: "Administrator".into(),
            vm_tools_dir: "/tmp/vm-tools".into(),
            key_path: "/tmp/vm-tools/keys/vm_ed25519".into(),
            leases_file: leases_file.to_string_lossy().into_owned(),
            adb_bin: "adb".into(),
            mobile_sandbox_url: "http://127.0.0.1:8796".into(),
            ios_host: X86SimHostConfig {
                ssh_port: 22213,
                hub_url: String::new(),
                hub_token: String::new(),
                hub_token_path: String::new(),
                pool: "ios".into(),
                env: HashMap::new(),
                slots: vec!["ios-1".into()],
            },
            macos_host: X86SimHostConfig {
                ssh_port: 22214,
                hub_url: String::new(),
                hub_token: String::new(),
                hub_token_path: String::new(),
                pool: String::new(),
                env: HashMap::new(),
                slots: vec![],
            },
            android_prod: vec![AndroidProdSlot {
                slot: "android-u1".into(),
                id: "u1".into(),
                unit: "android-managed-u1.service".into(),
                label: Some("MANAGED".into()),
                os: "Android 15 Play".into(),
                adb_port: 5564,
                grpc_port: 8554,
            }],
            android_pool_slots: vec![1],
            win11_vm_ids: vec![21],
            linux_vms: vec![LinuxVmConfig {
                vmid: 11,
                slot: "linux-11".into(),
                os: "Debian 12".into(),
                role: String::new(),
            }],
            arm64_remote: vec![Arm64RemoteConfig {
                slot: "arm64-1".into(),
                host: "remote".into(),
                unit: "remote:arm64-vm@1".into(),
                endpoint: "remote:127.0.0.1:22301".into(),
            }],
            config_file: None,
        }
    }

    fn make_stat(pid: u32, ppid: u32, ticks: u64, rss_pages: u64) -> String {
        // Fields after "comm) ": state ppid pgrp session tty_nr tpgid flags minflt
        // cminflt majflt cmajflt utime stime ... vsize rss
        let mut fields = vec![
            "S".to_string(),
            ppid.to_string(),
            "0".to_string(),
            "0".to_string(),
            "0".to_string(),
            "0".to_string(),
            "0".to_string(),
            "0".to_string(),
            "0".to_string(),
            "0".to_string(),
            "0".to_string(),
            ticks.to_string(),
            "0".to_string(),
            "0".to_string(),
            "0".to_string(),
            "20".to_string(),
            "0".to_string(),
            "1".to_string(),
            "0".to_string(),
            "0".to_string(),
            "1024".to_string(),
            rss_pages.to_string(),
        ];
        fields.truncate(22);
        format!("{pid} (test proc) {}", fields.join(" "))
    }

    #[test]
    fn parse_proc_stat_extracts_fields() {
        let raw = "4321 (my (weird) proc) S 1234 4321 4321 0 -1 4194304 100 0 0 0 150 25 0 0 20 0 1 0 999 2048 512";
        let st = parse_proc_stat(raw).expect("parse stat");
        assert_eq!(st.pid, 4321);
        assert_eq!(st.ppid, 1234);
        assert_eq!(st.ticks, 175);
        assert_eq!(st.rss_pages, 512);
    }

    #[test]
    fn parse_proc_stat_rejects_malformed() {
        assert!(parse_proc_stat("garbage").is_none());
        assert!(parse_proc_stat("12 (x) S 1").is_none());
        assert!(parse_proc_stat("12 (x) S notatt 0 0 0 0 0 0 0 0 10 5 0 0 0 0 0 0 0 0 0 0").is_none());
    }

    #[test]
    fn parse_proc_self_stat_real() {
        let raw = fs::read_to_string("/proc/self/stat").expect("read /proc/self/stat");
        let st = parse_proc_stat(&raw).expect("parse self stat");
        assert_eq!(st.pid, std::process::id());
        assert!(st.ppid > 0);
        let snap = ProcSnapshot::scan();
        assert!(snap.procs.contains_key(&std::process::id()));
        assert!(snap.clk_tck > 0 && snap.page_size > 0);
        let me = snap.procs[&std::process::id()];
        assert_eq!(me.pid, std::process::id());
        assert!(me.rss_pages > 0);
    }

    #[test]
    fn proc_snapshot_scan_from_fake_root() {
        let dir = temp_dir("scan");
        let p1 = dir.join("100");
        let p2 = dir.join("200");
        fs::create_dir_all(&p1).unwrap();
        fs::create_dir_all(&p2).unwrap();
        fs::write(p1.join("stat"), make_stat(100, 1, 12, 64)).unwrap();
        fs::write(p2.join("stat"), make_stat(200, 100, 8, 32)).unwrap();
        fs::write(dir.join("self"), "not a pid").unwrap();
        let snap = ProcSnapshot::scan_from_proc(&dir);
        assert_eq!(snap.procs.len(), 2);
        assert_eq!(snap.procs[&100].ticks, 12);
        assert_eq!(snap.procs[&200].ppid, 100);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn collect_tree_pids_walks_children() {
        let mut procs = HashMap::new();
        procs.insert(10, ProcStat { pid: 10, ppid: 1, ticks: 1, rss_pages: 1 });
        procs.insert(11, ProcStat { pid: 11, ppid: 10, ticks: 2, rss_pages: 1 });
        procs.insert(12, ProcStat { pid: 12, ppid: 11, ticks: 3, rss_pages: 1 });
        procs.insert(20, ProcStat { pid: 20, ppid: 1, ticks: 4, rss_pages: 1 });
        procs.insert(21, ProcStat { pid: 21, ppid: 20, ticks: 5, rss_pages: 1 });
        let snap = ProcSnapshot { procs, clk_tck: 100, page_size: 4096, sampled_at_ms: 1_000 };

        let tree = collect_tree_pids(&snap, 10);
        let expected: HashSet<u32> = [10, 11, 12].into_iter().collect();
        assert_eq!(tree, expected);
        assert!(collect_tree_pids(&snap, 0).is_empty());
        assert_eq!(
            collect_tree_pids(&snap, 20),
            [20, 21].into_iter().collect::<HashSet<u32>>()
        );
        // Unknown root still returns just the root.
        assert_eq!(
            collect_tree_pids(&snap, 999),
            [999].into_iter().collect::<HashSet<u32>>()
        );
    }

    #[test]
    fn proc_cpu_tracker_cold_warm_and_restart() {
        let tracker = ProcCpuTracker::new();
        let mut procs = HashMap::new();
        procs.insert(10, ProcStat { pid: 10, ppid: 1, ticks: 100, rss_pages: 1024 });
        procs.insert(11, ProcStat { pid: 11, ppid: 10, ticks: 50, rss_pages: 1024 });
        procs.insert(20, ProcStat { pid: 20, ppid: 1, ticks: 999, rss_pages: 4096 });
        let mut snap = ProcSnapshot { procs, clk_tck: 100, page_size: 4096, sampled_at_ms: 1_000 };

        // Cold sample: no CPU yet, ram = (1024+1024)*4096 bytes = 8 MiB.
        let (pct, ram) = tracker.sample_tree_stats(&snap, "slot-a", 10, 1_000);
        assert_eq!(pct, 0.0);
        assert_eq!(ram, 8);

        // Warm sample: +50 ticks over 1000 ms at 100 Hz = 50% CPU.
        snap.procs.get_mut(&10).unwrap().ticks = 130;
        snap.procs.get_mut(&11).unwrap().ticks = 70;
        let (pct, ram) = tracker.sample_tree_stats(&snap, "slot-a", 10, 2_000);
        assert_eq!(pct, 50.0);
        assert_eq!(ram, 8);

        // Rounding: +5 ticks over 300ms = 16.666...% -> 16.7.
        snap.procs.get_mut(&10).unwrap().ticks = 133;
        snap.procs.get_mut(&11).unwrap().ticks = 72;
        let (pct, _) = tracker.sample_tree_stats(&snap, "slot-a", 10, 2_300);
        assert_eq!(pct, 16.7);

        // Sub-window burst (<200ms) keeps last stable percentage and preserves the 2_300ms baseline.
        snap.procs.get_mut(&10).unwrap().ticks = 135;
        let (pct, _) = tracker.sample_tree_stats(&snap, "slot-a", 10, 2_350);
        assert_eq!(pct, 16.7);

        // Out-of-order older snapshot (ts <= 2_300ms) does not overwrite baseline or spike.
        let (pct, _) = tracker.sample_tree_stats(&snap, "slot-a", 10, 2_250);
        assert_eq!(pct, 16.7);

        // Next full window from preserved 2_300ms baseline: +10 ticks over 500ms = 20.0%.
        snap.procs.get_mut(&10).unwrap().ticks = 143;
        let (pct, _) = tracker.sample_tree_stats(&snap, "slot-a", 10, 2_800);
        assert_eq!(pct, 20.0);

        // Process restart (ticks go backwards) yields 0.0 and resets baseline.
        snap.procs.get_mut(&10).unwrap().ticks = 5;
        snap.procs.get_mut(&11).unwrap().ticks = 1;
        let (pct, _) = tracker.sample_tree_stats(&snap, "slot-a", 10, 3_000);
        assert_eq!(pct, 0.0);

        // Different key is independent (cold).
        let (pct, ram) = tracker.sample_tree_stats(&snap, "slot-b", 20, 4_000);
        assert_eq!(pct, 0.0);
        assert_eq!(ram, 16);

        // Missing pid returns zeros and doesn't poison state.
        let (pct, ram) = tracker.sample_tree_stats(&snap, "slot-c", 777, 5_000);
        assert_eq!((pct, ram), (0.0, 0));

        // Root pid 0 returns zeros.
        assert_eq!(tracker.sample_tree_stats(&snap, "slot-d", 0, 5_000), (0.0, 0));
    }

    #[test]
    fn parse_proc_net_tcp_counts_established_loopback() {
        let fixture = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 0100007F:C350 01 00000000:00000000 00:00000000 00000000  1000        0 111 1 0 100 0 0 10 0
   1: 0100007F:1F90 0100007F:C351 01 00000000:00000000 00:00000000 00000000  1000        0 222 1 0 100 0 0 10 0
   2: 0100007F:15BC 00000000:0000 0A 00000000:00000000 03:00000000 00000000     0        0 0 3 0 0 0 0
   3: 0100007F:15BC 0A000002:C350 01 00000000:00000000 00:00000000 00000000  1000        0 333 1 0 100 0 0 10 0
   4: 0200007F:1F90 0100007F:C352 01 00000000:00000000 00:00000000 00000000  1000        0 444 1 0 100 0 0 10 0
   5: 0100007F:15BC 0100007F:C353 01 00000000:00000000 00:00000000 00000000  1000        0 555 1 0 100 0 0 10 0
";
        let mut ignored = HashSet::new();
        ignored.insert(222u64);
        let counts = parse_proc_net_tcp(fixture, false, &ignored);
        // 0x1F90 = 8080 has connections 0 and 1, but 1's inode is ignored.
        assert_eq!(counts.get(&8080).copied(), Some(1));
        // 0x15BC = 5564 has connection 5 (2 is LISTEN, 3's remote, still loopback local).
        assert_eq!(counts.get(&5564).copied(), Some(2));
        assert_eq!(counts.len(), 2);
    }

    #[test]
    fn parse_proc_net_tcp6_counts_loopback() {
        let fixture = "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:1F90 00000000000000000000000001000000:C350 01 00000000:00000000 00:00000000 00000000  1000        0 111 1 0 100 0 0 10 0
   1: 0000000000000000FFFF00000100007F:1F90 0000000000000000FFFF00000100007F:C351 01 00000000:00000000 00:00000000 00000000  1000        0 222 1 0 100 0 0 10 0
   2: 00000000000000000000000000000000:1F90 00000000000000000000000001000000:C352 01 00000000:00000000 00:00000000 00000000  1000        0 333 1 0 100 0 0 10 0
";
        let counts = parse_proc_net_tcp(fixture, true, &HashSet::new());
        assert_eq!(counts.get(&8080).copied(), Some(2));
        assert_eq!(counts.len(), 1);
    }

    #[test]
    fn collect_self_socket_inodes_and_loopback_smoke() {
        let inodes = collect_self_socket_inodes();
        // May be empty if no sockets open; just ensure it runs and returns a set.
        let _ = inodes.len();
        let counts = count_loopback_established(&inodes);
        let _ = counts.len();
    }

    #[test]
    fn claim_slot_validation_errors() {
        let dir = temp_dir("claim_validation");
        let leases = dir.join("state/leases.json");
        let cfg = test_config(&leases);

        let err = claim_slot(&cfg, "nope", "alice", None, None, false).unwrap_err();
        assert_eq!((err.status, err.code.as_str()), (404, "unknown_slot"));

        let err = claim_slot(&cfg, "android-u1", "   ", None, None, false).unwrap_err();
        assert_eq!((err.status, err.code.as_str()), (400, "missing_owner"));

        for bad in [Some(0.0), Some(-5.0), Some(f64::NAN), Some(f64::INFINITY)] {
            let err = claim_slot(&cfg, "android-u1", "alice", None, bad, false).unwrap_err();
            assert_eq!((err.status, err.code.as_str()), (400, "invalid_ttl"));
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn claim_release_lifecycle_and_permissions() {
        let dir = temp_dir("lifecycle");
        let leases = dir.join("state/leases.json");
        let cfg = test_config(&leases);
        let before = now_ms();

        let lease = claim_slot(&cfg, "android-u1", "alice", Some("qa"), Some(10.0), false).unwrap();
        assert_eq!(lease.slot, "android-u1");
        assert_eq!(lease.by, "alice");
        assert_eq!(lease.purpose, "qa");
        assert!(lease.expires_at_ms >= before + 10 * 60_000);
        assert!(lease.expires_at_ms <= now_ms() + 10 * 60_000 + 100);

        // File exists with 0600 permissions.
        let meta = fs::metadata(&leases).expect("leases file");
        assert_eq!(meta.mode() & 0o777, 0o600);

        // Second owner is rejected with 409 slot_claimed + extra fields.
        let err = claim_slot(&cfg, "android-u1", "bob", Some("ci"), None, false).unwrap_err();
        assert_eq!((err.status, err.code.as_str()), (409, "slot_claimed"));
        let extra = err.extra.expect("extra");
        assert_eq!(extra["slot"], json!("android-u1"));
        assert_eq!(extra["owner"], json!("alice"));
        assert_eq!(extra["purpose"], json!("qa"));
        assert_eq!(extra["expires_at_ms"], json!(lease.expires_at_ms));

        // Same owner may re-claim (extends lease) with default TTL 120 min.
        let before2 = now_ms();
        let lease2 = claim_slot(&cfg, "android-u1", "alice", None, None, false).unwrap();
        assert_eq!(lease2.purpose, "testing");
        assert!(lease2.expires_at_ms >= before2 + 120 * 60_000);

        // Force claim by another owner succeeds.
        let lease3 = claim_slot(&cfg, "android-u1", "bob", Some("override"), Some(99999.0), true).unwrap();
        assert_eq!(lease3.by, "bob");
        assert!(lease3.expires_at_ms <= now_ms() + 1440 * 60_000 + 100);

        // check_lease_access: owner allowed, others denied, corrupt file fails closed.
        assert!(check_lease_access(&cfg, "android-u1", "bob").is_ok());
        let err = check_lease_access(&cfg, "android-u1", "alice").unwrap_err();
        assert_eq!((err.status, err.code.as_str()), (409, "slot_claimed"));
        let err = check_lease_access(&cfg, "android-u1", "").unwrap_err();
        assert_eq!((err.status, err.code.as_str()), (409, "slot_claimed"));
        assert!(check_lease_access(&cfg, "ios-1", "anyone").is_ok());

        // Release errors: empty by -> lease_owner_required; wrong owner -> slot_claimed.
        let err = release_slot(&cfg, "android-u1", "", false).unwrap_err();
        assert_eq!((err.status, err.code.as_str()), (409, "lease_owner_required"));
        let err = release_slot(&cfg, "android-u1", "alice", false).unwrap_err();
        assert_eq!((err.status, err.code.as_str()), (409, "slot_claimed"));

        // Non-owner release without force also error for unknown slot -> 404.
        let err = release_slot(&cfg, "missing", "alice", false).unwrap_err();
        assert_eq!((err.status, err.code.as_str()), (404, "unknown_slot"));

        // Owner release succeeds.
        let res = release_slot(&cfg, "android-u1", "bob", false).unwrap();
        assert_eq!(res["ok"], json!(true));
        assert_eq!(res["released"], json!(true));
        assert_eq!(res["slot"], json!("android-u1"));

        // Releasing again reports already_free.
        let res = release_slot(&cfg, "android-u1", "bob", false).unwrap();
        assert_eq!(res["released"], json!(false));
        assert_eq!(res["already_free"], json!(true));

        // Force release works even without owner.
        claim_slot(&cfg, "ios-1", "carol", None, None, false).unwrap();
        let res = release_slot(&cfg, "ios-1", "", true).unwrap();
        assert_eq!(res["released"], json!(true));

        // Corrupt leases: strict load fails closed, non-strict returns empty.
        fs::write(&leases, "{not json").unwrap();
        let err = load_leases(&leases, now_ms(), true).unwrap_err();
        assert_eq!((err.status, err.code.as_str()), (500, "leases_corrupt"));
        assert!(load_leases(&leases, now_ms(), false).unwrap().is_empty());
        let err = check_lease_access(&cfg, "android-u1", "bob").unwrap_err();
        assert_eq!((err.status, err.code.as_str()), (500, "leases_corrupt"));
        let err = claim_slot(&cfg, "android-u1", "bob", None, None, false).unwrap_err();
        assert_eq!((err.status, err.code.as_str()), (500, "leases_corrupt"));
        let err = release_slot(&cfg, "android-u1", "bob", true).unwrap_err();
        assert_eq!((err.status, err.code.as_str()), (500, "leases_corrupt"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_leases_prunes_expired_and_missing_file_ok() {
        let dir = temp_dir("load_prune");
        let path = dir.join("leases.json");
        assert!(load_leases(&path, 1000, true).unwrap().is_empty());

        let now = 1_000_000u64;
        let active = Lease {
            slot: "android-u1".into(),
            by: "alice".into(),
            purpose: "qa".into(),
            since: now_iso(),
            expires_at_ms: now + 60_000,
        };
        let expired = Lease {
            slot: "ios-1".into(),
            by: "bob".into(),
            purpose: "old".into(),
            since: now_iso(),
            expires_at_ms: now - 1,
        };
        let mut map = HashMap::new();
        map.insert("android-u1".into(), active.clone());
        map.insert("ios-1".into(), expired);
        save_leases_atomic(&path, &map).unwrap();

        let loaded = load_leases(&path, now, true).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded["android-u1"].by, "alice");

        // Array JSON is corrupt under strict.
        fs::write(&path, "[]").unwrap();
        let err = load_leases(&path, now, true).unwrap_err();
        assert_eq!((err.status, err.code.as_str()), (500, "leases_corrupt"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn overlay_leases_sets_lease_and_usage() {
        let dir = temp_dir("overlay");
        let path = dir.join("leases.json");
        let future = now_ms() + 600_000;
        let mut map = HashMap::new();
        map.insert(
            "android-u1".to_string(),
            Lease {
                slot: "android-u1".into(),
                by: "alice".into(),
                purpose: "qa".into(),
                since: now_iso(),
                expires_at_ms: future,
            },
        );
        save_leases_atomic(&path, &map).unwrap();

        let base_slot = |slot: &str, usage: &str| SlotStatus {
            slot: slot.into(),
            host: "h".into(),
            platform: "android".into(),
            os: "Android".into(),
            unit: "u".into(),
            state: "active".into(),
            cpu_pct: 0.0,
            ram_mib: 0,
            active_conns: 0,
            lease: None,
            usage: usage.into(),
            endpoint: "ep".into(),
        };
        let mut report = FleetStatusReport {
            ok: true,
            timestamp: "2026-01-01T00:00:00Z".into(),
            leases_file: path.to_string_lossy().into_owned(),
            platforms: vec!["android".into()],
            summary: HashMap::new(),
            total: 2,
            slots: vec![base_slot("android-u1", "IDLE"), base_slot("ios-1", "IDLE")],
            cached: false,
            transports: json!({}),
        };

        overlay_leases(&mut report, &path);
        assert!(report.slots[0].lease.is_some());
        assert_eq!(report.slots[0].lease.as_ref().unwrap().by, "alice");
        assert_eq!(report.slots[0].usage, "IN_USE(alice: qa)");
        assert!(report.slots[1].lease.is_none());
        assert_eq!(report.slots[1].usage, "IDLE");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn format_fleet_table_matches_js_layout() {
        let slot = |slot: &str, host: &str, os: &str, state: &str, cpu: f64, ram: u64, usage: &str, endpoint: &str| SlotStatus {
            slot: slot.into(),
            host: host.into(),
            platform: "x".into(),
            os: os.into(),
            unit: "u".into(),
            state: state.into(),
            cpu_pct: cpu,
            ram_mib: ram,
            active_conns: 0,
            lease: None,
            usage: usage.into(),
            endpoint: endpoint.into(),
        };
        let report = FleetStatusReport {
            ok: true,
            timestamp: "2026-01-01T00:00:00Z".into(),
            leases_file: "/tmp/leases.json".into(),
            platforms: vec![],
            summary: HashMap::new(),
            total: 3,
            slots: vec![
                slot("android-u1", "host", "Android 15 Play", "active", 123.45, 4096, "IDLE", "127.0.0.1:5554"),
                slot("ios-1", "host", "very-long-operating-system-name-here", "running", 0.0, 0, "IN_USE(alice: a very long purpose that gets truncated)", "endpoint-x"),
                slot("linux-11", "h2", "Debian 12", "stopped", 0.0, 512, "IDLE", "ep"),
            ],
            cached: false,
            transports: json!({}),
        };
        let table = format_fleet_table(&report);
        let lines: Vec<&str> = table.lines().collect();
        assert_eq!(
            lines[0],
            "5-Platform VM Fleet @ 2026-01-01T00:00:00Z (total=3, leases=/tmp/leases.json)"
        );
        let hdr = format!(
            "{:<13} {:<11} {:<24} {:<10} {:>5} {:>7} {:<26} ENDPOINT",
            "SLOT", "HOST", "OS", "STATE", "CPU%", "RAM_MB", "USAGE / OWNER"
        );
        assert_eq!(lines[1], hdr);
        assert_eq!(lines[2], "-".repeat(hdr.len()));
        assert_eq!(lines.len(), 6);

        let expected_row0 = format!(
            "{:<13} {:<11} {:<24} {:<10} {:>5} {:>7} {:<26} {}",
            "android-u1", "host", "Android 15 Play", "active", "123.5", "4096", "IDLE", "127.0.0.1:5554"
        );
        assert_eq!(lines[3], expected_row0);

        let expected_row1 = format!(
            "{:<13} {:<11} {:<24} {:<10} {:>5} {:>7} {:<26} {}",
            "ios-1",
            "host",
            "very-long-operating-syst",
            "running",
            "-",
            "-",
            "IN_USE(alice: a very long ",
            "endpoint-x"
        );
        assert_eq!(lines[4], expected_row1);

        let expected_row2 = format!(
            "{:<13} {:<11} {:<24} {:<10} {:>5} {:>7} {:<26} {}",
            "linux-11", "h2", "Debian 12", "stopped", "0.0", "512", "IDLE", "ep"
        );
        assert_eq!(lines[5], expected_row2);
    }

    #[test]
    fn systemd_batch_parse_and_query_graceful() {
        let stdout = "\
Id=android-managed-u1.service
ActiveState=active
MainPID=1234

Id=vm-android@1.service
ActiveState=inactive
MainPID=0
";
        let units = vec![
            "android-managed-u1.service".to_string(),
            "vm-android@1.service".to_string(),
        ];
        let parsed = parse_systemd_batch(stdout, &units);
        assert_eq!(parsed["android-managed-u1.service"], ("active".to_string(), 1234));
        assert_eq!(parsed["vm-android@1.service"], ("inactive".to_string(), 0));

        // Empty query never spawns systemctl and returns empty map.
        assert!(query_systemd_units(&[]).is_empty());
        // Real query must never panic even if systemd is unavailable.
        let res = query_systemd_units(&["definitely-not-a-real-unit-xyz.service".to_string()]);
        let _ = res.len();
    }

    #[test]
    fn read_qemu_pid_handles_valid_invalid_missing() {
        let dir = temp_dir("qemu_pid");
        fs::write(dir.join("qemu.pid"), "4321\n").unwrap();
        assert_eq!(read_qemu_pid(&dir), Some(4321));
        fs::write(dir.join("qemu.pid"), "0\n").unwrap();
        assert_eq!(read_qemu_pid(&dir), None);
        fs::write(dir.join("qemu.pid"), "abc\n").unwrap();
        assert_eq!(read_qemu_pid(&dir), None);
        fs::remove_file(dir.join("qemu.pid")).unwrap();
        assert_eq!(read_qemu_pid(&dir), None);
        let _ = fs::remove_dir_all(&dir);
    }
}
