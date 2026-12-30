#!/usr/bin/env bash
# Persistent Android 16.1 (API 36.1) KVM pool slot launcher for systemd vm-android@.service
# Slot N -> AVD pool_android16_N, ADB port 5568+2*N, gRPC port 8568+2*N
set -euo pipefail

SLOT="${1:?usage: android-pool-launch.sh <slot_id>}"
[[ "$SLOT" =~ ^[0-9]+$ ]] && (( 10#$SLOT >= 1 && 10#$SLOT <= 20 )) || { echo "invalid slot: $SLOT" >&2; exit 2; }

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/../.." && pwd -P)"
VM_TOOLS_DIR="${VM_TOOLS_DIR:-/data01/vm-tools}"

export ANDROID_SDK_ROOT="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-/data01/android-dev/sdk}}"
export ANDROID_HOME="$ANDROID_SDK_ROOT"
export MOBILE_SANDBOX_AVD_HOME="${MOBILE_SANDBOX_AVD_HOME:-${VM_TOOLS_DIR}/android-avd}"
export MOBILE_SANDBOX_TMPDIR="${MOBILE_SANDBOX_TMPDIR:-/dev/shm/vm-android-tmp}"
export MOBILE_SANDBOX_AVD="${VM_ANDROID_AVD_PREFIX:-pool_android16_}${SLOT}"
export MOBILE_SANDBOX_EMU_PORT="$((5568 + 2 * SLOT))"
export MOBILE_SANDBOX_GRPC_PORT="$((8568 + 2 * SLOT))"
export MOBILE_SANDBOX_CORES="${VM_ANDROID_CORES:-8}"
export MOBILE_SANDBOX_MEMORY="${VM_ANDROID_MEMORY:-6144}"
export MOBILE_SANDBOX_SNAPSHOT="${VM_ANDROID_SNAPSHOT:-pool_ready}"

exec "${REPO_ROOT}/scripts/android-launch.sh"
