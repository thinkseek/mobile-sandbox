#!/usr/bin/env bash
set -euo pipefail

# High-density KVM Android RL Worker Pool Manager (`up` | `status` | `down`).
# Clones an immutable golden AVD into `/dev/shm` tmpfs using CoW overlays (zero writes to golden
# image, zero collision with running `pa_phone_u1` / `pa_phone_u2`), allocates non-overlapping
# ADB/gRPC ports, and emits a ready-to-use `MOBILE_SANDBOX_FLEET_JSON` manifest.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CLONE_SCRIPT="${SCRIPT_DIR}/android-clone.sh"
LAUNCH_SCRIPT="${SCRIPT_DIR}/android-launch.sh"

SUB="${1:-status}"
shift || true

GOLDEN="pa_phone_golden"
COUNT="2"
RAM_MB="2048"
CORES="2"
BASE_PORT="5570"
BASE_GRPC="8570"
POOL_DIR="/dev/shm/ms-rl-pool"
AVD_HOME="${MOBILE_SANDBOX_AVD_HOME:-${ANDROID_AVD_HOME:-./data/avd}}"
SDK_ROOT="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-/opt/android-sdk}}"
SNAPSHOT="pa_ready"

usage() {
  cat <<'EOF'
Usage: scripts/android-pool.sh <up|status|down> [options]
  --golden NAME     Source golden AVD name (default: pa_phone_golden)
  --count N         Number of RL worker slots (default: 2)
  --ram-mb MB       RAM per worker (default: 2048)
  --cores N         vCPUs per worker (default: 2)
  --base-port PORT  Starting emulator console/ADB port (step +2, default: 5570)
  --base-grpc PORT  Starting gRPC port (step +2, default: 8570)
  --pool-dir DIR    tmpfs/NVMe pool working dir (default: /dev/shm/ms-rl-pool)
  --avd-home DIR    Source AVD root directory
  --sdk-root DIR    Android SDK root directory
  --snapshot NAME   Snapshot to boot each worker from (default: pa_ready)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --golden) GOLDEN="$2"; shift 2 ;;
    --count) COUNT="$2"; shift 2 ;;
    --ram-mb) RAM_MB="$2"; shift 2 ;;
    --cores) CORES="$2"; shift 2 ;;
    --base-port) BASE_PORT="$2"; shift 2 ;;
    --base-grpc) BASE_GRPC="$2"; shift 2 ;;
    --pool-dir) POOL_DIR="$2"; shift 2 ;;
    --avd-home) AVD_HOME="$2"; shift 2 ;;
    --sdk-root) SDK_ROOT="$2"; shift 2 ;;
    --snapshot) SNAPSHOT="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

POOL_DIR="$(node -e '
  const path = require("node:path");
  const raw = process.argv[1] || "";
  if (!raw || raw.includes("\0")) process.exit(1);
  const p = path.resolve(raw);
  if (!/^\/(?:dev\/shm|tmp|data01)\/[^/]+/.test(p)) process.exit(1);
  console.log(p);
' "$POOL_DIR")" || { echo "refusing unsafe --pool-dir (must be a non-root child of /dev/shm, /tmp, or /data01): $POOL_DIR" >&2; exit 1; }

port_in_use() {
  local p="$1"
  node -e '
    const net = require("node:net");
    const s = net.connect({ host: "127.0.0.1", port: Number(process.argv[1]) });
    s.on("connect", () => { s.destroy(); process.exit(0); });
    s.on("error", () => process.exit(1));
  ' "$p" >/dev/null 2>&1
}

if [[ "$SUB" == "status" ]]; then
  if [[ -f "${POOL_DIR}/manifest.json" ]]; then
    cat "${POOL_DIR}/manifest.json"
  else
    echo '{"ok":true,"running":false,"slots":[]}'
  fi
  exit 0
fi

if [[ "$SUB" == "down" ]]; then
  if [[ -d "$POOL_DIR" && ! -f "${POOL_DIR}/manifest.json" && ! -d "${POOL_DIR}/pids" ]]; then
    echo "android-pool: refusing to remove ${POOL_DIR} (missing manifest.json / pids sentinel)" >&2
    exit 1
  fi
  if [[ -d "${POOL_DIR}/pids" ]]; then
    shopt -s nullglob
    for pf in "${POOL_DIR}/pids"/*.pid; do
      pid="$(cat "$pf" 2>/dev/null || true)"
      if [[ "$pid" =~ ^[0-9]+$ ]] && kill -0 "$pid" 2>/dev/null; then
        kill -TERM "$pid" 2>/dev/null || true
        for _ in $(seq 1 10); do
          kill -0 "$pid" 2>/dev/null || break
          sleep 0.5
        done
        kill -KILL "$pid" 2>/dev/null || true
      fi
    done
    shopt -u nullglob
  fi
  if [[ -d "$POOL_DIR" ]]; then
    node -e 'require("node:fs").rmSync(process.argv[1], { recursive: true, force: true });' "$POOL_DIR"
  fi
  echo '{"ok":true,"stopped":true}'
  exit 0
fi

if [[ "$SUB" != "up" ]]; then
  usage >&2
  exit 2
fi

[[ "$GOLDEN" =~ ^[a-zA-Z0-9_-]{2,48}$ ]] || { echo "invalid --golden: $GOLDEN" >&2; exit 1; }
[[ "$COUNT" =~ ^[0-9]+$ ]] && [[ "$COUNT" -ge 1 ]] && [[ "$COUNT" -le 64 ]] || { echo "invalid --count: $COUNT" >&2; exit 1; }
[[ "$RAM_MB" =~ ^[0-9]+$ ]] && [[ "$RAM_MB" -ge 1024 ]] || { echo "invalid --ram-mb: $RAM_MB" >&2; exit 1; }
[[ "$CORES" =~ ^[0-9]+$ ]] && [[ "$CORES" -ge 1 ]] || { echo "invalid --cores: $CORES" >&2; exit 1; }
[[ "$BASE_PORT" =~ ^[0-9]+$ ]] && [[ "$BASE_GRPC" =~ ^[0-9]+$ ]] || { echo "invalid ports" >&2; exit 1; }

if [[ ! -d "${AVD_HOME}/${GOLDEN}.avd" ]]; then
  echo "android-pool: missing golden AVD at ${AVD_HOME}/${GOLDEN}.avd" >&2
  exit 1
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

mkdir -p "${POOL_DIR}/avd" "${POOL_DIR}/pids" "${POOL_DIR}/logs"
FLEET_ENTRIES=()

for i in $(seq 0 $((COUNT - 1))); do
  slot_id="rl${i}"
  avd_name="ms_${slot_id}"
  p=$((BASE_PORT + i * 2))
  gp=$((BASE_GRPC + i * 2))
  ANDROID_SDK_ROOT="$SDK_ROOT" \
  ANDROID_HOME="$SDK_ROOT" \
    "$CLONE_SCRIPT" --with-snapshots --src-home "$AVD_HOME" --dst-home "${POOL_DIR}/avd" "$avd_name" "$GOLDEN" >/dev/null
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
    "$LAUNCH_SCRIPT" >"${POOL_DIR}/logs/${slot_id}.log" 2>&1 &
  echo "$!" > "${POOL_DIR}/pids/${slot_id}.pid"
  FLEET_ENTRIES+=("{\"id\":\"${slot_id}\",\"avd\":\"${avd_name}\",\"grpcUrl\":\"http://127.0.0.1:${gp}\",\"adbSerial\":\"emulator-${p}\",\"width\":540,\"height\":960}")
done

MANIFEST="{\"ok\":true,\"pool_dir\":\"${POOL_DIR}\",\"golden\":\"${GOLDEN}\",\"snapshot\":\"${SNAPSHOT}\",\"fleet\":[$(IFS=,; echo "${FLEET_ENTRIES[*]}")]}"
echo "$MANIFEST" > "${POOL_DIR}/manifest.json"
echo "$MANIFEST"
