#!/usr/bin/env bash
set -euo pipefail

export ANDROID_AVD_HOME="${ANDROID_AVD_HOME:-/data/avd}"
AVD_NAME="${MOBILE_SANDBOX_AVD:-sandbox_u1}"
ANDROID_API="${ANDROID_API:-34}"
ANDROID_IMG_TAG="${ANDROID_IMG_TAG:-google_apis}"
ANDROID_ABI="${ANDROID_ABI:-x86_64}"

mkdir -p "${ANDROID_AVD_HOME}" /data/apks /data/archive

if [[ ! -d "${ANDROID_AVD_HOME}/${AVD_NAME}.avd" ]]; then
  echo "no" | avdmanager create avd \
    --name "${AVD_NAME}" \
    --package "system-images;android-${ANDROID_API};${ANDROID_IMG_TAG};${ANDROID_ABI}" \
    --device "pixel_5" \
    --path "${ANDROID_AVD_HOME}/${AVD_NAME}.avd"
fi

# Enable hardware keyboard so gRPC sendKey({ text }) works on API 29+ Pixel profiles.
AVD_CFG="${ANDROID_AVD_HOME}/${AVD_NAME}.avd/config.ini"
if [[ -f "${AVD_CFG}" ]]; then
  if grep -q '^hw\.keyboard=' "${AVD_CFG}"; then
    sed -i 's/^hw\.keyboard=.*/hw.keyboard=yes/' "${AVD_CFG}"
  else
    printf '\nhw.keyboard=yes\n' >> "${AVD_CFG}"
  fi
fi

EMU_PID=""
GW_PID=""
cleanup() {
  trap - EXIT INT TERM
  [[ -n "${GW_PID}" ]] && kill "${GW_PID}" 2>/dev/null || true
  [[ -n "${EMU_PID}" ]] && kill "${EMU_PID}" 2>/dev/null || true
  wait 2>/dev/null || true
}
trap cleanup EXIT INT TERM

MOBILE_SANDBOX_AVD="${AVD_NAME}" \
MOBILE_SANDBOX_AVD_HOME="${ANDROID_AVD_HOME}" \
MOBILE_SANDBOX_PORT="${MOBILE_SANDBOX_EMU_PORT:-5554}" \
MOBILE_SANDBOX_GRPC_PORT="${MOBILE_SANDBOX_GRPC_PORT:-8554}" \
  /opt/mobile-sandbox/scripts/android-launch.sh &
EMU_PID=$!

# Start the gateway immediately; /health reports emulator_ready=true once gRPC responds.
# Bind 0.0.0.0 inside the container so Docker port publishing (127.0.0.1:8796:8796) works from host.
MOBILE_SANDBOX_HOST="${MOBILE_SANDBOX_HOST:-0.0.0.0}" \
MOBILE_SANDBOX_PORT="${MOBILE_SANDBOX_PORT:-8796}" \
MOBILE_SANDBOX_GRPC_URL="http://127.0.0.1:${MOBILE_SANDBOX_GRPC_PORT:-8554}" \
MOBILE_SANDBOX_ADB_SERIAL="emulator-${MOBILE_SANDBOX_EMU_PORT:-5554}" \
MOBILE_SANDBOX_APK_DIR="/data/apks" \
  node /opt/mobile-sandbox/src/cli.mjs serve &
GW_PID=$!

wait -n "${EMU_PID}" "${GW_PID}"
