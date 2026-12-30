#!/usr/bin/env bash
set -euo pipefail

# High-density KVM Android RL Worker Pool Manager (`up` | `status` | `down`).
# Clones an immutable golden AVD into `/dev/shm` tmpfs using CoW overlays (zero writes to golden
# image, zero collision with running `pa_phone_u1` / `pa_phone_u2`), allocates non-overlapping
# ADB/gRPC ports, optionally waits for full gRPC + ADB boot readiness, and emits a ready-to-use
# `MOBILE_SANDBOX_FLEET_JSON` manifest.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CLONE_SCRIPT="${SCRIPT_DIR}/android-clone.sh"
LAUNCH_SCRIPT="${SCRIPT_DIR}/android-launch.sh"

SUB="${1:-status}"
shift || true

GOLDEN="pa_phone_golden"
COUNT="2"
RAM_MB="2048"
CORES="2"
RAM_EXPLICIT=0
CORES_EXPLICIT=0
BASE_PORT="5570"
BASE_GRPC="8570"
POOL_DIR="/dev/shm/ms-rl-pool"
SNAPSHOT="pa_ready"
WAIT_READY=0
READY_TIMEOUT="120"

AVD_HOME="${MOBILE_SANDBOX_AVD_HOME:-${ANDROID_AVD_HOME:-}}"
if [[ -z "$AVD_HOME" ]]; then
  if [[ -d "/data01/pa-phones/avd" ]]; then AVD_HOME="/data01/pa-phones/avd"; else AVD_HOME="./data/avd"; fi
fi
SDK_ROOT="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-}}"
if [[ -z "$SDK_ROOT" ]]; then
  if [[ -d "/data01/android-dev/sdk" ]]; then SDK_ROOT="/data01/android-dev/sdk"; else SDK_ROOT="/opt/android-sdk"; fi
fi

usage() {
  cat <<'EOF'
Usage: scripts/android-pool.sh <up|status|down> [options]
  --golden NAME        Source golden AVD name (default: pa_phone_golden)
  --count N            Number of RL worker slots (default: 2)
  --ram-mb MB          RAM per worker (default: auto from snapshot hardware.ini/config.ini, else 2048)
  --cores N            vCPUs per worker (default: auto from snapshot hardware.ini/config.ini, else 2)
  --base-port PORT     Starting emulator console/ADB port (step +2, default: 5570)
  --base-grpc PORT     Starting gRPC port (step +2, default: 8570)
  --pool-dir DIR       tmpfs/NVMe pool working dir (default: /dev/shm/ms-rl-pool)
  --avd-home DIR       Source AVD root directory
  --sdk-root DIR       Android SDK root directory
  --snapshot NAME      Snapshot to boot each worker from (default: pa_ready)
  --wait               Block until all workers accept gRPC and report sys.boot_completed=1
  --ready-timeout SEC  Timeout for --wait in seconds (default: 120)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --golden) GOLDEN="$2"; shift 2 ;;
    --count) COUNT="$2"; shift 2 ;;
    --ram-mb) RAM_MB="$2"; RAM_EXPLICIT=1; shift 2 ;;
    --cores) CORES="$2"; CORES_EXPLICIT=1; shift 2 ;;
    --base-port) BASE_PORT="$2"; shift 2 ;;
    --base-grpc) BASE_GRPC="$2"; shift 2 ;;
    --pool-dir) POOL_DIR="$2"; shift 2 ;;
    --avd-home) AVD_HOME="$2"; shift 2 ;;
    --sdk-root) SDK_ROOT="$2"; shift 2 ;;
    --snapshot) SNAPSHOT="$2"; shift 2 ;;
    --wait) WAIT_READY=1; shift ;;
    --ready-timeout) READY_TIMEOUT="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

NODE_BIN="$(command -v node || true)"
if [[ -z "$NODE_BIN" && -x "${HOME}/.local/bin/node" ]]; then
  NODE_BIN="${HOME}/.local/bin/node"
fi
[[ -n "$NODE_BIN" && -x "$NODE_BIN" ]] || { echo "android-pool: node binary not found" >&2; exit 1; }

POOL_DIR="$("$NODE_BIN" -e '
  const path = require("node:path");
  const raw = process.argv[1] || "";
  if (!raw || raw.includes("\0")) process.exit(1);
  const p = path.resolve(raw);
  if (!/^\/(?:dev\/shm|tmp|data00|data01)\/[^/]+/.test(p)) process.exit(1);
  console.log(p);
' "$POOL_DIR")" || { echo "refusing unsafe --pool-dir (must be a non-root child of /dev/shm, /tmp, /data00, or /data01): $POOL_DIR" >&2; exit 1; }

port_in_use() {
  local p="$1"
  "$NODE_BIN" -e '
    const net = require("node:net");
    const s = net.connect({ host: "127.0.0.1", port: Number(process.argv[1]) });
    s.on("connect", () => { s.destroy(); process.exit(0); });
    s.on("error", () => process.exit(1));
  ' "$p" >/dev/null 2>&1
}

read_ini_value() {
  local file="$1" key="$2"
  [[ -f "$file" ]] || return 0
  awk -F'=' -v k="$key" '{
    kk=$1; gsub(/^[ \t]+|[ \t]+$/, "", kk);
    if (kk == k) { vv=$2; gsub(/^[ \t]+|[ \t]+$/, "", vv); print vv; exit }
  }' "$file"
}

kill_scoped_emulator_procs() {
  local avd="$1" port="$2" sig="$3"
  ps -eo pid=,comm=,args= | awk -v avd="$avd" -v port="$port" '
    $2 ~ /^(qemu-system|emulator|crashpad_handle)/ &&
    $0 ~ ("-avd " avd "( |$)") &&
    $0 ~ ("-port " port "( |$)") { print $1 }
  ' | while read -r mp; do
    [[ "$mp" =~ ^[0-9]+$ ]] && kill "-${sig}" "$mp" 2>/dev/null || true
  done
}

pid_belongs_to_pool() {
  local pid="$1" slot_id="$2" avd="${3:-}" port="${4:-}"
  [[ "$pid" =~ ^[0-9]+$ ]] || return 1
  local comm="" args=""
  read -r comm args < <(ps -p "$pid" -o comm=,args= 2>/dev/null || true)
  [[ -n "$comm" ]] || return 1
  if [[ "$args" == *"${POOL_DIR}"* ]]; then
    return 0
  fi
  local match_avd="${avd:-ms_${slot_id}}"
  [[ "$match_avd" =~ ^[a-zA-Z0-9_-]{2,48}$ ]] || return 1
  if [[ "$comm" =~ ^(qemu-system|emulator) && "$args" =~ (^|[[:space:]])-avd[[:space:]]+${match_avd}([[:space:]]|$) ]]; then
    if [[ -z "$port" ]]; then
      return 0
    fi
    [[ "$port" =~ ^[0-9]+$ ]] && [[ "$args" =~ (^|[[:space:]])-port[[:space:]]+${port}([[:space:]]|$) ]] && return 0
  fi
  return 1
}

pool_teardown() {
  if [[ -d "$POOL_DIR" && ! -f "${POOL_DIR}/manifest.json" && ! -d "${POOL_DIR}/pids" ]]; then
    echo "android-pool: refusing to remove ${POOL_DIR} (missing manifest.json / pids sentinel)" >&2
    return 1
  fi

  local manifest_rows=""
  if [[ -f "${POOL_DIR}/manifest.json" ]]; then
    manifest_rows="$("$NODE_BIN" -e '
      const fs = require("node:fs");
      const m = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
      for (const s of (m.fleet || [])) {
        const rawId = String(s.id || "");
        const id = /^[a-zA-Z0-9_-]{1,48}$/.test(rawId) ? rawId : "";
        const rawSerial = String(s.adbSerial || "");
        const serial = /^emulator-\d+$/.test(rawSerial) ? rawSerial : "";
        const rawAvd = String(s.avd || "");
        const avd = /^[a-zA-Z0-9_-]{2,48}$/.test(rawAvd) ? rawAvd : "";
        const portMatch = serial.match(/emulator-(\d+)/);
        const port = portMatch && /^\d+$/.test(portMatch[1]) ? portMatch[1] : "";
        let grpcPort = "";
        try {
          const gp = new URL(String(s.grpcUrl || "")).port || "";
          if (/^\d+$/.test(gp)) grpcPort = gp;
        } catch {}
        console.log([id, avd, serial, port, grpcPort].join("|"));
      }
    ' "${POOL_DIR}/manifest.json" 2>/dev/null || true)"
  fi

  local adb_bin="${SDK_ROOT}/platform-tools/adb"
  if [[ -x "$adb_bin" && -n "$manifest_rows" ]]; then
    while IFS='|' read -r _id _avd serial _port _gport; do
      [[ -n "$serial" ]] || continue
      timeout 3 "$adb_bin" -s "$serial" emu kill >/dev/null 2>&1 || true
    done <<< "$manifest_rows"
  fi

  local recorded_pids=()
  if [[ -d "${POOL_DIR}/pids" ]]; then
    shopt -s nullglob
    for pf in "${POOL_DIR}/pids"/*.pid; do
      local pid slot_id slot_avd="" slot_port=""
      pid="$(cat "$pf" 2>/dev/null || true)"
      slot_id="$(basename "$pf" .pid)"
      if [[ -n "$manifest_rows" ]]; then
        while IFS='|' read -r mid mavd _mserial mport _mgport; do
          if [[ -n "$mid" && "$mid" == "$slot_id" ]]; then
            slot_avd="$mavd"
            slot_port="$mport"
            break
          fi
        done <<< "$manifest_rows"
      fi
      if [[ "$pid" =~ ^[0-9]+$ ]] && pid_belongs_to_pool "$pid" "$slot_id" "$slot_avd" "$slot_port"; then
        recorded_pids+=("$pid")
        pkill -TERM -P "$pid" 2>/dev/null || true
        kill -TERM "$pid" 2>/dev/null || true
      fi
    done
    shopt -u nullglob
  fi

  for _ in $(seq 1 16); do
    local any_alive=0
    for pid in "${recorded_pids[@]:-}"; do
      [[ -n "$pid" ]] || continue
      if kill -0 "$pid" 2>/dev/null; then any_alive=1; fi
    done
    [[ "$any_alive" -eq 0 ]] && break
    sleep 0.5
  done

  for pid in "${recorded_pids[@]:-}"; do
    [[ -n "$pid" ]] || continue
    if kill -0 "$pid" 2>/dev/null; then
      pkill -KILL -P "$pid" 2>/dev/null || true
      kill -KILL "$pid" 2>/dev/null || true
    fi
  done

  if [[ -n "$manifest_rows" ]]; then
    while IFS='|' read -r _id avd _serial port _gport; do
      [[ -n "$avd" && -n "$port" ]] || continue
      kill_scoped_emulator_procs "$avd" "$port" "TERM"
    done <<< "$manifest_rows"
    sleep 0.5
    while IFS='|' read -r _id avd _serial port _gport; do
      [[ -n "$avd" && -n "$port" ]] || continue
      kill_scoped_emulator_procs "$avd" "$port" "KILL"
    done <<< "$manifest_rows"
  fi

  for _ in $(seq 1 6); do
    local busy=0
    for pid in "${recorded_pids[@]:-}"; do
      [[ -n "$pid" ]] || continue
      if kill -0 "$pid" 2>/dev/null; then busy=1; fi
    done
    if [[ -n "$manifest_rows" ]]; then
      while IFS='|' read -r _id _avd _serial port gport; do
        if [[ -n "$port" ]] && port_in_use "$port"; then busy=1; fi
        if [[ -n "$gport" ]] && port_in_use "$gport"; then busy=1; fi
      done <<< "$manifest_rows"
    fi
    [[ "$busy" -eq 0 ]] && break
    sleep 0.5
  done

  local leftovers=()
  for pid in "${recorded_pids[@]:-}"; do
    [[ -n "$pid" ]] || continue
    if kill -0 "$pid" 2>/dev/null; then leftovers+=("pid:${pid}"); fi
  done
  if [[ -n "$manifest_rows" ]]; then
    while IFS='|' read -r _id _avd _serial port gport; do
      if [[ -n "$port" ]] && port_in_use "$port"; then leftovers+=("port:${port}"); fi
      if [[ -n "$gport" ]] && port_in_use "$gport"; then leftovers+=("grpc:${gport}"); fi
    done <<< "$manifest_rows"
  fi
  if [[ ${#leftovers[@]} -gt 0 ]]; then
    echo "android-pool: teardown incomplete; lingering resources: ${leftovers[*]}" >&2
    return 1
  fi

  if [[ -d "$POOL_DIR" ]]; then
    "$NODE_BIN" -e 'require("node:fs").rmSync(process.argv[1], { recursive: true, force: true });' "$POOL_DIR"
  fi
  return 0
}

if [[ "$SUB" == "status" ]]; then
  if [[ -f "${POOL_DIR}/manifest.json" ]]; then
    "$NODE_BIN" -e '
      const fs = require("node:fs");
      const net = require("node:net");
      const path = require("node:path");
      const poolDir = process.argv[1];
      const manifest = JSON.parse(fs.readFileSync(path.join(poolDir, "manifest.json"), "utf8"));
      const checkPort = (port) => new Promise((resolve) => {
        if (!port) return resolve(false);
        const s = net.connect({ host: "127.0.0.1", port: Number(port) });
        const done = (ok) => { try { s.destroy(); } catch {} resolve(ok); };
        s.setTimeout(500, () => done(false));
        s.on("connect", () => done(true));
        s.on("error", () => done(false));
      });
      (async () => {
        const slots = [];
        for (const f of (manifest.fleet || [])) {
          let pid = 0, alive = false;
          try {
            pid = Number(fs.readFileSync(path.join(poolDir, "pids", `${f.id}.pid`), "utf8").trim());
            if (Number.isInteger(pid) && pid > 0) {
              process.kill(pid, 0);
              const cmdline = fs.readFileSync(`/proc/${pid}/cmdline`, "utf8").replace(/\0/g, " ");
              const avdOk = typeof f.avd === "string" && /^[a-zA-Z0-9_-]{2,48}$/.test(f.avd)
                && new RegExp(`(?:^|\\s)-avd\\s+${f.avd}(?:\\s|$)`).test(cmdline);
              if (cmdline.includes(poolDir) || avdOk) alive = true;
            }
          } catch {}
          let grpcPort = 0;
          try { grpcPort = Number(new URL(f.grpcUrl).port); } catch {}
          const grpc_ready = await checkPort(grpcPort);
          slots.push({ id: f.id, avd: f.avd, adbSerial: f.adbSerial, grpcUrl: f.grpcUrl, pid: alive ? pid : null, alive, grpc_ready });
        }
        const alive_count = slots.filter((s) => s.alive).length;
        const grpc_ready_count = slots.filter((s) => s.grpc_ready).length;
        console.log(JSON.stringify({
          ok: true,
          running: alive_count > 0 || grpc_ready_count > 0,
          pool_dir: manifest.pool_dir,
          golden: manifest.golden,
          snapshot: manifest.snapshot,
          ram_mb: manifest.ram_mb,
          cores: manifest.cores,
          alive_count,
          grpc_ready_count,
          fleet: manifest.fleet,
          slots,
        }));
      })();
    ' "$POOL_DIR"
  else
    echo '{"ok":true,"running":false,"alive_count":0,"grpc_ready_count":0,"slots":[]}'
  fi
  exit 0
fi

if [[ "$SUB" == "down" ]]; then
  pool_teardown
  echo '{"ok":true,"stopped":true}'
  exit 0
fi

if [[ "$SUB" != "up" ]]; then
  usage >&2
  exit 2
fi

[[ "$GOLDEN" =~ ^[a-zA-Z0-9_-]{2,48}$ ]] || { echo "invalid --golden: $GOLDEN" >&2; exit 1; }
[[ "$COUNT" =~ ^[1-9][0-9]*$ ]] && [[ "$COUNT" -le 64 ]] || { echo "invalid --count: $COUNT" >&2; exit 1; }
[[ "$RAM_MB" =~ ^[1-9][0-9]*$ ]] && [[ "$RAM_MB" -ge 1024 ]] || { echo "invalid --ram-mb: $RAM_MB" >&2; exit 1; }
[[ "$CORES" =~ ^[1-9][0-9]*$ ]] || { echo "invalid --cores: $CORES" >&2; exit 1; }
[[ "$BASE_PORT" =~ ^[1-9][0-9]*$ ]] && [[ "$BASE_GRPC" =~ ^[1-9][0-9]*$ ]] || { echo "invalid ports (must be positive decimal integers without leading zeros)" >&2; exit 1; }
EMU_END=$((BASE_PORT + COUNT * 2 - 1))
GRPC_END=$((BASE_GRPC + (COUNT - 1) * 2))
if (( BASE_PORT < 5554 || BASE_PORT % 2 != 0 || EMU_END > 65535 )); then
  echo "android-pool: --base-port must be even, >= 5554, and fit within <= 65535 (got base=${BASE_PORT}, count=${COUNT})" >&2
  exit 1
fi
if (( BASE_GRPC < 1024 || GRPC_END > 65535 )); then
  echo "android-pool: --base-grpc must be >= 1024 and fit within <= 65535 (got base=${BASE_GRPC}, count=${COUNT})" >&2
  exit 1
fi
if (( BASE_PORT <= GRPC_END && BASE_GRPC <= EMU_END )); then
  echo "android-pool: port ranges overlap between emulator [${BASE_PORT}-${EMU_END}] and gRPC [${BASE_GRPC}-${GRPC_END}]" >&2
  exit 1
fi
[[ "$SNAPSHOT" =~ ^[a-zA-Z0-9_-]{1,40}$ ]] || { echo "invalid --snapshot: $SNAPSHOT" >&2; exit 1; }
[[ "$READY_TIMEOUT" =~ ^[1-9][0-9]*$ ]] && [[ "$READY_TIMEOUT" -ge 5 ]] || { echo "invalid --ready-timeout: $READY_TIMEOUT" >&2; exit 1; }

if [[ ! -d "${AVD_HOME}/${GOLDEN}.avd" ]]; then
  echo "android-pool: missing golden AVD at ${AVD_HOME}/${GOLDEN}.avd" >&2
  exit 1
fi

if [[ "$RAM_EXPLICIT" -eq 0 ]]; then
  detected_ram="$(read_ini_value "${AVD_HOME}/${GOLDEN}.avd/snapshots/${SNAPSHOT}/hardware.ini" "hw.ramSize")"
  [[ -n "$detected_ram" ]] || detected_ram="$(read_ini_value "${AVD_HOME}/${GOLDEN}.avd/config.ini" "hw.ramSize")"
  detected_ram="$(echo "${detected_ram:-}" | sed -E 's/[[:space:]]*[mM][bB]?$//')"
  if [[ "$detected_ram" =~ ^[1-9][0-9]*$ && "$detected_ram" -ge 1024 ]]; then RAM_MB="$detected_ram"; fi
fi
if [[ "$CORES_EXPLICIT" -eq 0 ]]; then
  detected_cores="$(read_ini_value "${AVD_HOME}/${GOLDEN}.avd/snapshots/${SNAPSHOT}/hardware.ini" "hw.cpu.ncore")"
  [[ -n "$detected_cores" ]] || detected_cores="$(read_ini_value "${AVD_HOME}/${GOLDEN}.avd/config.ini" "hw.cpu.ncore")"
  if [[ "$detected_cores" =~ ^[1-9][0-9]*$ ]]; then CORES="$detected_cores"; fi
fi
LCD_WIDTH="$(read_ini_value "${AVD_HOME}/${GOLDEN}.avd/snapshots/${SNAPSHOT}/hardware.ini" "hw.lcd.width")"
[[ -n "$LCD_WIDTH" ]] || LCD_WIDTH="$(read_ini_value "${AVD_HOME}/${GOLDEN}.avd/hardware-qemu.ini" "hw.lcd.width")"
[[ -n "$LCD_WIDTH" ]] || LCD_WIDTH="$(read_ini_value "${AVD_HOME}/${GOLDEN}.avd/config.ini" "hw.lcd.width")"
[[ "$LCD_WIDTH" =~ ^[1-9][0-9]*$ ]] || LCD_WIDTH="540"
LCD_HEIGHT="$(read_ini_value "${AVD_HOME}/${GOLDEN}.avd/snapshots/${SNAPSHOT}/hardware.ini" "hw.lcd.height")"
[[ -n "$LCD_HEIGHT" ]] || LCD_HEIGHT="$(read_ini_value "${AVD_HOME}/${GOLDEN}.avd/hardware-qemu.ini" "hw.lcd.height")"
[[ -n "$LCD_HEIGHT" ]] || LCD_HEIGHT="$(read_ini_value "${AVD_HOME}/${GOLDEN}.avd/config.ini" "hw.lcd.height")"
[[ "$LCD_HEIGHT" =~ ^[1-9][0-9]*$ ]] || LCD_HEIGHT="960"

if [[ -d "$POOL_DIR" ]]; then
  if [[ ! -f "${POOL_DIR}/manifest.json" && ! -d "${POOL_DIR}/pids" ]]; then
    echo "android-pool: refusing to reuse ${POOL_DIR} (missing manifest.json / pids sentinel)" >&2
    exit 1
  fi
  if [[ -d "${POOL_DIR}/pids" ]]; then
    shopt -s nullglob
    for pf in "${POOL_DIR}/pids"/*.pid; do
      pid="$(cat "$pf" 2>/dev/null || true)"
      slot_id="$(basename "$pf" .pid)"
      if [[ "$pid" =~ ^[0-9]+$ ]] && pid_belongs_to_pool "$pid" "$slot_id"; then
        echo "android-pool: pool at ${POOL_DIR} already has running pid ${pid}; run down first" >&2
        exit 1
      fi
    done
    shopt -u nullglob
  fi
fi

for i in $(seq 0 $((COUNT - 1))); do
  p=$((BASE_PORT + i * 2))
  ap=$((p + 1))
  gp=$((BASE_GRPC + i * 2))
  if port_in_use "$p" || port_in_use "$ap" || port_in_use "$gp"; then
    echo "android-pool: port collision detected on console=${p}, adb=${ap}, or grpc=${gp}" >&2
    exit 1
  fi
done

if [[ -d "$POOL_DIR" ]]; then
  "$NODE_BIN" -e 'require("node:fs").rmSync(process.argv[1], { recursive: true, force: true });' "$POOL_DIR"
fi

mkdir -p "${POOL_DIR}/avd" "${POOL_DIR}/pids" "${POOL_DIR}/logs" "${POOL_DIR}/tmp"

CLONE_SNAP_ARGS=()
if [[ -d "${AVD_HOME}/${GOLDEN}.avd/snapshots/${SNAPSHOT}" ]]; then
  CLONE_SNAP_ARGS=(--snapshot "$SNAPSHOT")
fi

CLONE_PIDS=()
for i in $(seq 0 $((COUNT - 1))); do
  slot_id="rl${i}"
  avd_name="ms_${slot_id}"
  ANDROID_SDK_ROOT="$SDK_ROOT" \
  ANDROID_HOME="$SDK_ROOT" \
    "$CLONE_SCRIPT" --with-snapshots "${CLONE_SNAP_ARGS[@]}" --src-home "$AVD_HOME" --dst-home "${POOL_DIR}/avd" "$avd_name" "$GOLDEN" >"${POOL_DIR}/logs/clone-${slot_id}.log" 2>&1 &
  CLONE_PIDS+=("$!")
done

CLONE_FAIL=0
for i in "${!CLONE_PIDS[@]}"; do
  if ! wait "${CLONE_PIDS[$i]}"; then
    echo "android-pool: clone failed for rl${i}:" >&2
    tail -n 30 "${POOL_DIR}/logs/clone-rl${i}.log" >&2 || true
    CLONE_FAIL=1
  fi
done
if [[ "$CLONE_FAIL" -ne 0 ]]; then
  "$NODE_BIN" -e 'require("node:fs").rmSync(process.argv[1], { recursive: true, force: true });' "$POOL_DIR"
  exit 1
fi

for i in $(seq 0 $((COUNT - 1))); do
  slot_id="rl${i}"
  avd_name="ms_${slot_id}"
  p=$((BASE_PORT + i * 2))
  gp=$((BASE_GRPC + i * 2))
  mkdir -p "${POOL_DIR}/tmp/${slot_id}"
  ANDROID_SDK_ROOT="$SDK_ROOT" \
  ANDROID_HOME="$SDK_ROOT" \
  MOBILE_SANDBOX_AVD_HOME="${POOL_DIR}/avd" \
  MOBILE_SANDBOX_AVD="$avd_name" \
  MOBILE_SANDBOX_EMU_PORT="$p" \
  MOBILE_SANDBOX_GRPC_PORT="$gp" \
  MOBILE_SANDBOX_CORES="$CORES" \
  MOBILE_SANDBOX_MEMORY="$RAM_MB" \
  MOBILE_SANDBOX_SNAPSHOT="$SNAPSHOT" \
  MOBILE_SANDBOX_NO_SNAPSHOT_SAVE="1" \
  MOBILE_SANDBOX_TMPDIR="${POOL_DIR}/tmp/${slot_id}" \
    "$LAUNCH_SCRIPT" >"${POOL_DIR}/logs/${slot_id}.log" 2>&1 &
  echo "$!" > "${POOL_DIR}/pids/${slot_id}.pid"
done

MANIFEST="$("$NODE_BIN" -e '
  const [poolDir, golden, snapshot, ramMb, cores, basePort, baseGrpc, count, lcdWidth, lcdHeight] = process.argv.slice(1);
  const n = Number(count);
  const width = Number(lcdWidth) || 540;
  const height = Number(lcdHeight) || 960;
  const fleet = Array.from({ length: n }, (_, i) => {
    const slotId = `rl${i}`;
    const p = Number(basePort) + i * 2;
    const gp = Number(baseGrpc) + i * 2;
    return {
      id: slotId,
      avd: `ms_${slotId}`,
      grpcUrl: `http://127.0.0.1:${gp}`,
      adbSerial: `emulator-${p}`,
      width,
      height,
    };
  });
  console.log(JSON.stringify({
    ok: true,
    pool_dir: poolDir,
    golden,
    snapshot,
    ram_mb: Number(ramMb),
    cores: Number(cores),
    fleet,
  }));
' "$POOL_DIR" "$GOLDEN" "$SNAPSHOT" "$RAM_MB" "$CORES" "$BASE_PORT" "$BASE_GRPC" "$COUNT" "$LCD_WIDTH" "$LCD_HEIGHT")"
echo "$MANIFEST" > "${POOL_DIR}/manifest.json"

if [[ "$WAIT_READY" -eq 1 ]]; then
  ADB_BIN="${SDK_ROOT}/platform-tools/adb"
  if ! "$NODE_BIN" -e '
    const fs = require("node:fs");
    const net = require("node:net");
    const path = require("node:path");
    const { execFile } = require("node:child_process");
    const [poolDir, adbBin, basePortStr, baseGrpcStr, countStr, timeoutStr] = process.argv.slice(1);
    const basePort = Number(basePortStr);
    const baseGrpc = Number(baseGrpcStr);
    const count = Number(countStr);
    const timeoutMs = Number(timeoutStr) * 1000;
    const hasAdb = (() => { try { fs.accessSync(adbBin, fs.constants.X_OK); return true; } catch { return false; } })();

    const checkPort = (port) => new Promise((resolve) => {
      const s = net.connect({ host: "127.0.0.1", port });
      const done = (ok) => { try { s.destroy(); } catch {} resolve(ok); };
      s.setTimeout(400, () => done(false));
      s.on("connect", () => done(true));
      s.on("error", () => done(false));
    });

    const checkBooted = (serial) => new Promise((resolve) => {
      if (!hasAdb) return resolve(false);
      execFile(adbBin, ["-s", serial, "shell", "getprop", "sys.boot_completed"], { timeout: 3000 }, (err, stdout) => {
        if (err) return resolve(false);
        resolve(String(stdout || "").trim() === "1");
      });
    });

    const reconnectPoolSlots = (targets) => Promise.all(targets.map((sl) => new Promise((resolve) => {
      if (!hasAdb) return resolve();
      execFile(adbBin, ["-s", sl.serial, "reconnect"], { timeout: 3000 }, () => resolve());
    })));

    const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
    const slots = Array.from({ length: count }, (_, i) => ({
      id: `rl${i}`,
      serial: `emulator-${basePort + i * 2}`,
      grpcPort: baseGrpc + i * 2,
      pidFile: path.join(poolDir, "pids", `rl${i}.pid`),
      booted: false,
    }));

    (async () => {
      const deadline = Date.now() + timeoutMs;
      let lastReconnect = 0;
      while (Date.now() < deadline) {
        for (const sl of slots) {
          let pid = 0;
          try { pid = Number(fs.readFileSync(sl.pidFile, "utf8").trim()); } catch {}
          if (!Number.isInteger(pid) || pid <= 0) {
            console.error(`android-pool: worker ${sl.id} missing valid pid during --wait`);
            process.exit(2);
          }
          try { process.kill(pid, 0); } catch {
            console.error(`android-pool: worker ${sl.id} exited prematurely during --wait`);
            process.exit(2);
          }
        }
        const grpcStates = await Promise.all(slots.map((sl) => checkPort(sl.grpcPort)));
        const anyGrpc = grpcStates.some(Boolean);
        await Promise.all(slots.map(async (sl, idx) => {
          if (!sl.booted && grpcStates[idx]) {
            sl.booted = await checkBooted(sl.serial);
          }
        }));
        if (slots.every((sl, idx) => grpcStates[idx] && sl.booted)) process.exit(0);
        if (anyGrpc && Date.now() - lastReconnect >= 5000) {
          lastReconnect = Date.now();
          const pending = slots.filter((sl, idx) => grpcStates[idx] && !sl.booted);
          if (pending.length) await reconnectPoolSlots(pending);
        }
        await sleep(500);
      }
      console.error(`android-pool: timed out after ${timeoutStr}s waiting for ${count} workers`);
      process.exit(1);
    })();
  ' "$POOL_DIR" "$ADB_BIN" "$BASE_PORT" "$BASE_GRPC" "$COUNT" "$READY_TIMEOUT"; then
    for lf in "${POOL_DIR}/logs"/rl*.log; do
      echo "=== ${lf} ===" >&2
      tail -n 30 "$lf" >&2 || true
    done
    pool_teardown || true
    exit 1
  fi
fi

echo "$MANIFEST"
