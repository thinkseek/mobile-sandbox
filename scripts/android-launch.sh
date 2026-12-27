#!/usr/bin/env bash
set -euo pipefail

# Parameterized Android Emulator launcher:
# - Uses KVM + named snapshot load when /dev/kvm is read/writable.
# - Falls back cleanly to QEMU MTTCG (-cores 2 -tb-size 512) without /dev/kvm.

SDK_ROOT="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-/opt/android-sdk}}"
export ANDROID_HOME="$SDK_ROOT"
export ANDROID_SDK_ROOT="$SDK_ROOT"
export ANDROID_AVD_HOME="${MOBILE_SANDBOX_AVD_HOME:-${ANDROID_AVD_HOME:-./data/avd}}"
export TMPDIR="${MOBILE_SANDBOX_TMPDIR:-/dev/shm/mobile-sandbox-tmp}"
mkdir -p "$TMPDIR"

# Emulator binaries need their bundled shared libs (libc++, protobuf, emugl, ...)
# plus host compatibility libs such as libX11-xcb.so.1 on minimal hosts (e.g. n252,
# where /data01/android-dev/syslibs provides them). Prepend existing SDK dirs and
# append only directories that actually exist; override with MOBILE_SANDBOX_EMU_LD_LIBRARY_PATH.
EMU_LIB_DIRS=()
for d in \
  "${SDK_ROOT}/emulator/lib64/vulkan" \
  "${SDK_ROOT}/emulator/lib64/gles_swiftshader" \
  "${SDK_ROOT}/emulator/lib64" \
  "${SDK_ROOT}/emulator/lib64/qt/lib"; do
  [[ -d "$d" ]] && EMU_LIB_DIRS+=("$d")
done
IFS=':' read -r -a EXTRA_EMU_LIB_DIRS <<< "${MOBILE_SANDBOX_EMU_LD_LIBRARY_PATH:-}" || true
for d in "${EXTRA_EMU_LIB_DIRS[@]}" /data01/android-dev/syslibs/usr/lib/x86_64-linux-gnu; do
  [[ -n "${d:-}" && -d "$d" ]] && EMU_LIB_DIRS+=("$d")
done
if [[ ${#EMU_LIB_DIRS[@]} -gt 0 ]]; then
  export LD_LIBRARY_PATH="$(IFS=:; echo "${EMU_LIB_DIRS[*]}")${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi
# Fail fast with an actionable message if the headless qemu binary still lacks libs.
QEMU_HEADLESS="${SDK_ROOT}/emulator/qemu/linux-x86_64/qemu-system-x86_64-headless"
if [[ -x "$QEMU_HEADLESS" ]]; then
  MISSING_LIBS="$(ldd "$QEMU_HEADLESS" 2>/dev/null | awk '/not found/{print $1}' | sort -u | tr '\n' ' ' || true)"
  if [[ -n "$MISSING_LIBS" ]]; then
    echo "android-launch: emulator has unresolved libraries: $MISSING_LIBS" >&2
    echo "android-launch: set MOBILE_SANDBOX_EMU_LD_LIBRARY_PATH to a directory providing them." >&2
    exit 1
  fi
fi

AVD="${MOBILE_SANDBOX_AVD:-sandbox_u1}"
PORT="${MOBILE_SANDBOX_EMU_PORT:-5554}"
GRPC_PORT="${MOBILE_SANDBOX_GRPC_PORT:-8554}"
SNAPSHOT="${MOBILE_SANDBOX_SNAPSHOT:-ready}"
DNS="${MOBILE_SANDBOX_DNS:-223.5.5.5,8.8.8.8,1.1.1.1}"

# Detect the AVD target API so heavier Google APIs images (API 30+ with
# ndk_translation / Google Play services) get enough RAM and vCPUs under TCG.
# API 29 default images boot stably on the lightweight 2c/1536m profile.
AVD_API=""
AVD_INI="${ANDROID_AVD_HOME}/${AVD}.ini"
if [[ -f "$AVD_INI" ]]; then
  AVD_API="$(grep -E '^target=' "$AVD_INI" 2>/dev/null | head -n1 | cut -d= -f2- | grep -oE '[0-9]+' | head -n1 || true)"
fi
API_HEAVY=0
if [[ -n "$AVD_API" && "$AVD_API" -ge 30 ]]; then API_HEAVY=1; fi

if [[ -r /dev/kvm && -w /dev/kvm ]]; then
  CORES="${MOBILE_SANDBOX_CORES:-4}"
  MEMORY="${MOBILE_SANDBOX_MEMORY:-4096}"
else
  if [[ "$API_HEAVY" -eq 1 ]]; then
    # API 30+ Google APIs images run Google apps + ndk_translation. 2 vCPUs keep
    # MTTCG lock/TLB contention low (the same guidance as the light profile);
    # 3 GB avoids the system_server watchdog/OOM seen at 1.5-2 GB during first
    # boot. Empirically a 4-vCPU MTTCG profile was slower (no boot after 35 min).
    CORES="${MOBILE_SANDBOX_CORES:-2}"
    MEMORY="${MOBILE_SANDBOX_MEMORY:-3072}"
  else
    # Under MTTCG, 2 vCPUs avoid TLB/lock contention (empirically ~32% faster than 4).
    CORES="${MOBILE_SANDBOX_CORES:-2}"
    MEMORY="${MOBILE_SANDBOX_MEMORY:-1536}"
  fi
fi
echo "android-launch: AVD=$AVD target_api=${AVD_API:-unknown} accel=$([[ -r /dev/kvm && -w /dev/kvm ]] && echo kvm || echo tcg) cores=$CORES memory=${MEMORY}MB grpc=$GRPC_PORT port=$PORT" >&2

ARGS=(
  -avd "$AVD"
  -port "$PORT"
  -grpc "$GRPC_PORT"
  -no-window
  -no-audio
  -no-boot-anim
  -no-metrics
  -gpu swiftshader_indirect
  -memory "$MEMORY"
  -cores "$CORES"
  -dns-server "$DNS"
)

if [[ -n "${MOBILE_SANDBOX_EXTRA_PROPS:-}" ]]; then
  for kv in ${MOBILE_SANDBOX_EXTRA_PROPS}; do
    ARGS+=(-prop "$kv")
  done
fi

# Opt-in clean userdata wipe (e.g. after a crashed system_server left a dirty
# qcow2). Wipes userdata/cache on this one launch; subsequent boots persist.
if [[ "${MOBILE_SANDBOX_WIPE_DATA:-0}" == "1" ]]; then
  ARGS+=(-wipe-data)
fi

if [[ -r /dev/kvm && -w /dev/kvm ]]; then
  ARGS+=(-accel on)
  SNAP_PB="${ANDROID_AVD_HOME}/${AVD}.avd/snapshots/${SNAPSHOT}/snapshot.pb"
  if [[ -f "$SNAP_PB" ]] && [[ "$(stat -c%s "$SNAP_PB" 2>/dev/null || echo 0)" -gt 64 ]]; then
    ARGS+=(-snapshot "$SNAPSHOT")
  else
    ARGS+=(-no-snapshot-load)
  fi
  if [[ "${MOBILE_SANDBOX_NO_SNAPSHOT_SAVE:-0}" == "1" ]]; then
    ARGS+=(-no-snapshot-save)
  fi
else
  export ANDROID_I_WANT_MY_TCG=yes
  ARGS+=(-accel off -no-snapshot-load -no-snapshot-save -qemu -accel tcg,thread=multi -tb-size 512)
fi

if [[ -n "${MOBILE_SANDBOX_HTTP_PROXY:-}" ]]; then
  ARGS+=(-http-proxy "$MOBILE_SANDBOX_HTTP_PROXY")
fi

# Do not inherit host HTTP proxy vars unless explicitly requested via MOBILE_SANDBOX_HTTP_PROXY
# (prevents emulator 502 handshake failures on hosts with direct outbound access).
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY

"${SDK_ROOT}/platform-tools/adb" start-server || true
exec "${SDK_ROOT}/emulator/emulator" "${ARGS[@]}"
