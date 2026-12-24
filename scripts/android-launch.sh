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

AVD="${MOBILE_SANDBOX_AVD:-sandbox_u1}"
PORT="${MOBILE_SANDBOX_EMU_PORT:-5554}"
GRPC_PORT="${MOBILE_SANDBOX_GRPC_PORT:-8554}"
SNAPSHOT="${MOBILE_SANDBOX_SNAPSHOT:-ready}"
DNS="${MOBILE_SANDBOX_DNS:-223.5.5.5,1.1.1.1}"

if [[ -r /dev/kvm && -w /dev/kvm ]]; then
  CORES="${MOBILE_SANDBOX_CORES:-4}"
  MEMORY="${MOBILE_SANDBOX_MEMORY:-2048}"
else
  # Under MTTCG, 2 vCPUs avoid TLB/lock contention (empirically ~32% faster than 4).
  CORES="${MOBILE_SANDBOX_CORES:-2}"
  MEMORY="${MOBILE_SANDBOX_MEMORY:-1536}"
fi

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

if [[ -r /dev/kvm && -w /dev/kvm ]]; then
  ARGS+=(-accel on)
  SNAP_PB="${ANDROID_AVD_HOME}/${AVD}.avd/snapshots/${SNAPSHOT}/snapshot.pb"
  if [[ -f "$SNAP_PB" ]] && [[ "$(stat -c%s "$SNAP_PB" 2>/dev/null || echo 0)" -gt 64 ]]; then
    ARGS+=(-snapshot "$SNAPSHOT")
  else
    ARGS+=(-no-snapshot-load)
  fi
else
  export ANDROID_I_WANT_MY_TCG=yes
  ARGS+=(-accel off -no-snapshot-load -no-snapshot-save -qemu -accel tcg,thread=multi -tb-size 512)
fi

"${SDK_ROOT}/platform-tools/adb" start-server || true
exec "${SDK_ROOT}/emulator/emulator" "${ARGS[@]}"
