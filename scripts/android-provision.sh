#!/usr/bin/env bash
set -euo pipefail

# Idempotent AVD creator, OS tuner, APK preinstaller, and snapshot generator
# for Google Play Store / Google APIs Android cloud phone golden images.
# Designed to work cleanly on both unrooted Play Store (`user`) builds and
# rooted `userdebug` builds without requiring `adb root` or `su`.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
LAUNCH_SCRIPT="${SCRIPT_DIR}/android-launch.sh"

AVD="pa_phone_golden"
API="35"
VARIANT="google_apis_playstore"
AVD_HOME="${MOBILE_SANDBOX_AVD_HOME:-${ANDROID_AVD_HOME:-./data/avd}}"
SDK_ROOT="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-/opt/android-sdk}}"
RAM_MB="4096"
CORES="4"
DISK_GB="16"
WIDTH="540"
HEIGHT="960"
DENSITY="240"
PORT="5570"
GRPC_PORT="8570"
APK_DIR=""
SNAPSHOT="pa_ready"
TIMEZONE="Asia/Shanghai"
LOCALE=""
BOOT_TIMEOUT_S="240"
DEXOPT_TIMEOUT_S="90"

usage() {
  cat <<'EOF'
Usage: scripts/android-provision.sh [options]
  --avd NAME           Target AVD name (default: pa_phone_golden)
  --api API            Android API level (default: 35)
  --variant VARIANT    System image variant (default: google_apis_playstore)
  --avd-home DIR       AVD root directory
  --sdk-root DIR       Android SDK root directory
  --ram MB             RAM in MB (default: 4096)
  --cores N            vCPU count (default: 4)
  --disk-gb GB         Data partition size in GiB (default: 16)
  --width PX           LCD width (default: 540)
  --height PX          LCD height (default: 960)
  --density DPI        LCD density (default: 240)
  --port PORT          Emulator console/ADB port (default: 5570)
  --grpc-port PORT     Emulator gRPC port (default: 8570)
  --apk-dir DIR        Optional directory of *.apk files to preinstall
  --snapshot NAME      Snapshot name to save after provisioning (default: pa_ready)
  --timezone TZ        Timezone to apply (default: Asia/Shanghai)
  --locale LOCALE      Optional locale to apply (best-effort on user builds)
  --boot-timeout SEC   Max boot wait seconds (default: 240)
  --dexopt-timeout SEC Max bg-dexopt wait seconds (default: 90)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --avd) AVD="$2"; shift 2 ;;
    --api) API="$2"; shift 2 ;;
    --variant) VARIANT="$2"; shift 2 ;;
    --avd-home) AVD_HOME="$2"; shift 2 ;;
    --sdk-root) SDK_ROOT="$2"; shift 2 ;;
    --ram) RAM_MB="$2"; shift 2 ;;
    --cores) CORES="$2"; shift 2 ;;
    --disk-gb) DISK_GB="$2"; shift 2 ;;
    --width) WIDTH="$2"; shift 2 ;;
    --height) HEIGHT="$2"; shift 2 ;;
    --density) DENSITY="$2"; shift 2 ;;
    --port) PORT="$2"; shift 2 ;;
    --grpc-port) GRPC_PORT="$2"; shift 2 ;;
    --apk-dir) APK_DIR="$2"; shift 2 ;;
    --snapshot) SNAPSHOT="$2"; shift 2 ;;
    --timezone) TIMEZONE="$2"; shift 2 ;;
    --locale) LOCALE="$2"; shift 2 ;;
    --boot-timeout) BOOT_TIMEOUT_S="$2"; shift 2 ;;
    --dexopt-timeout) DEXOPT_TIMEOUT_S="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

[[ "$AVD" =~ ^[a-zA-Z0-9_-]{2,48}$ ]] || { echo "invalid --avd: $AVD" >&2; exit 1; }
[[ "$API" =~ ^[0-9]+(\.[0-9]+)?$ ]] || { echo "invalid --api: $API" >&2; exit 1; }
[[ "$VARIANT" =~ ^[a-zA-Z0-9_]+$ ]] || { echo "invalid --variant: $VARIANT" >&2; exit 1; }
[[ "$SNAPSHOT" =~ ^[a-zA-Z0-9_-]{1,40}$ ]] || { echo "invalid --snapshot: $SNAPSHOT" >&2; exit 1; }
[[ "$DISK_GB" =~ ^[0-9]+$ ]] && [[ "$DISK_GB" -ge 4 ]] || { echo "invalid --disk-gb: $DISK_GB" >&2; exit 1; }

SYSIMG_REL="system-images/android-${API}/${VARIANT}/x86_64/"
SYSIMG_DIR="${SDK_ROOT}/${SYSIMG_REL}"
if [[ ! -f "${SYSIMG_DIR}/system.img" ]]; then
  echo "android-provision: missing system image at ${SYSIMG_DIR}/system.img" >&2
  exit 1
fi

PLAYSTORE_ENABLED="no"
if [[ "$VARIANT" == *playstore* ]]; then
  PLAYSTORE_ENABLED="yes"
fi

ADB="${SDK_ROOT}/platform-tools/adb"
SERIAL="emulator-${PORT}"
AVD_DIR="${AVD_HOME}/${AVD}.avd"
AVD_INI="${AVD_HOME}/${AVD}.ini"
DISK_BYTES="$(( DISK_GB * 1024 * 1024 * 1024 ))"
EMU_LOG="${AVD_DIR}/provision-emu.log"

mkdir -p "$AVD_DIR"

# Refuse to overwrite or collide with a running emulator for this AVD.
if ps -eo pid=,comm=,args= | awk -v avd="$AVD" '$2 ~ /^(emulator|qemu-system)/ && $0 ~ ("-avd " avd "( |$)") { found=1 } END { exit !found }'; then
  echo "android-provision: emulator for AVD '${AVD}' is already running" >&2
  exit 1
fi

# Ensure an SD card exists for media/downloads without forcing Java/avdmanager.
SDCARD_IMG="${AVD_DIR}/sdcard.img"
if [[ ! -f "$SDCARD_IMG" && -x "${SDK_ROOT}/emulator/mksdcard" ]]; then
  "${SDK_ROOT}/emulator/mksdcard" -l sdcard 2048M "$SDCARD_IMG"
fi

cat > "$AVD_INI" <<EOF
avd.ini.encoding=UTF-8
path=${AVD_DIR}
target=android-${API}
EOF

cat > "${AVD_DIR}/config.ini" <<EOF
PlayStore.enabled = ${PLAYSTORE_ENABLED}
abi.type = x86_64
avd.id = ${AVD}
avd.ini.encoding = UTF-8
avd.name = ${AVD}
disk.cachePartition = yes
disk.cachePartition.size = 66MB
disk.dataPartition.size = ${DISK_BYTES}
fastboot.forceChosenSnapshotBoot = no
fastboot.forceColdBoot = no
fastboot.forceFastBoot = yes
hw.accelerometer = yes
hw.audioInput = yes
hw.audioOutput = yes
hw.battery = yes
hw.camera.back = emulated
hw.camera.front = none
hw.cpu.arch = x86_64
hw.cpu.ncore = ${CORES}
hw.dPad = no
hw.device.manufacturer = Google
hw.device.name = pixel_7
hw.displayRegion.0.1.height = 0
hw.displayRegion.0.1.width = 0
hw.gps = yes
hw.gpu.enabled = yes
hw.gpu.mode = swiftshader_indirect
hw.gsmModem = yes
hw.gyroscope = yes
hw.initialOrientation = portrait
hw.keyboard = yes
hw.keyboard.lid = yes
hw.lcd.backlight = yes
hw.lcd.circular = false
hw.lcd.density = ${DENSITY}
hw.lcd.depth = 32
hw.lcd.height = ${HEIGHT}
hw.lcd.transparent = false
hw.lcd.vsync = 60
hw.lcd.width = ${WIDTH}
hw.mainKeys = no
hw.ramSize = ${RAM_MB}
hw.screen = multi-touch
hw.sdCard = yes
hw.sensors.orientation = yes
hw.sensors.proximity = yes
image.sysdir.1 = ${SYSIMG_REL}
runtime.network.latency = none
runtime.network.speed = full
sdcard.size = 2048M
showDeviceFrame = no
skin.dynamic = yes
skin.name = ${WIDTH}x${HEIGHT}
tag.display = $([[ "$PLAYSTORE_ENABLED" == "yes" ]] && echo "Google Play" || echo "Google APIs")
tag.id = ${VARIANT}
vm.heapSize = 512
EOF

EMU_PID=""
cleanup() {
  if [[ -n "$EMU_PID" ]] && kill -0 "$EMU_PID" 2>/dev/null; then
    "$ADB" -s "$SERIAL" emu kill >/dev/null 2>&1 || true
    for _ in $(seq 1 30); do
      kill -0 "$EMU_PID" 2>/dev/null || break
      sleep 1
    done
    kill -9 "$EMU_PID" 2>/dev/null || true
    wait "$EMU_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT

echo "android-provision: launching ${AVD} (api=${API}, variant=${VARIANT}, ram=${RAM_MB}MB, cores=${CORES}, disk=${DISK_GB}GB, port=${PORT}, grpc=${GRPC_PORT})"
T_BOOT_START="$(date +%s)"
ANDROID_SDK_ROOT="$SDK_ROOT" \
ANDROID_HOME="$SDK_ROOT" \
MOBILE_SANDBOX_AVD_HOME="$AVD_HOME" \
MOBILE_SANDBOX_AVD="$AVD" \
MOBILE_SANDBOX_EMU_PORT="$PORT" \
MOBILE_SANDBOX_GRPC_PORT="$GRPC_PORT" \
MOBILE_SANDBOX_CORES="$CORES" \
MOBILE_SANDBOX_MEMORY="$RAM_MB" \
MOBILE_SANDBOX_SNAPSHOT="__cold__" \
  "$LAUNCH_SCRIPT" >"$EMU_LOG" 2>&1 &
EMU_PID="$!"

# Wait for ADB device, sys.boot_completed=1, and PackageManager readiness.
DEADLINE=$(( T_BOOT_START + BOOT_TIMEOUT_S ))
BOOTED=0
while [[ "$(date +%s)" -lt "$DEADLINE" ]]; do
  if ! kill -0 "$EMU_PID" 2>/dev/null; then
    echo "android-provision: emulator exited early; tail of ${EMU_LOG}:" >&2
    tail -n 40 "$EMU_LOG" >&2 || true
    exit 1
  fi
  if [[ "$("$ADB" -s "$SERIAL" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" == "1" ]] \
    && "$ADB" -s "$SERIAL" shell pm path android >/dev/null 2>&1; then
    BOOTED=1
    break
  fi
  sleep 2
done
if [[ "$BOOTED" -ne 1 ]]; then
  echo "android-provision: timed out waiting for ${SERIAL} boot after ${BOOT_TIMEOUT_S}s" >&2
  tail -n 40 "$EMU_LOG" >&2 || true
  exit 1
fi
T_BOOT_END="$(date +%s)"
echo "android-provision: booted in $(( T_BOOT_END - T_BOOT_START ))s"

# Wait briefly for GMS package registration on Google APIs / Play Store images.
if [[ "$VARIANT" == google_apis* ]]; then
  for _ in $(seq 1 20); do
    if "$ADB" -s "$SERIAL" shell pm path com.google.android.gms >/dev/null 2>&1; then
      break
    fi
    sleep 1
  done
fi

echo "android-provision: applying OS performance and automation settings"
adb_sh() { "$ADB" -s "$SERIAL" shell "$@" >/dev/null 2>&1 || true; }
adb_sh settings put global window_animation_scale 0
adb_sh settings put global transition_animation_scale 0
adb_sh settings put global animator_duration_scale 0
adb_sh settings put system screen_off_timeout 2147483647
adb_sh settings put global stay_on_while_plugged_in 7
adb_sh settings put system accelerometer_rotation 0
adb_sh settings put secure user_setup_complete 1
adb_sh settings put global device_provisioned 1
adb_sh settings put global captive_portal_detection_enabled 0
adb_sh settings put global captive_portal_mode 0
adb_sh svc power stayon true
adb_sh locksettings set-disabled true
adb_sh input keyevent 82

# Apply timezone (works on both rooted userdebug and unrooted Play Store user builds).
if [[ -n "$TIMEZONE" ]]; then
  adb_sh settings put global auto_time_zone 0
  if ! "$ADB" -s "$SERIAL" shell setprop persist.sys.timezone "$TIMEZONE" >/dev/null 2>&1; then
    if ! "$ADB" -s "$SERIAL" shell su 0 setprop persist.sys.timezone "$TIMEZONE" >/dev/null 2>&1; then
      adb_sh service call alarm 3 s16 "$TIMEZONE"
    fi
  fi
fi

# Best-effort locale (requires root on user builds).
if [[ -n "$LOCALE" ]]; then
  if ! "$ADB" -s "$SERIAL" shell setprop persist.sys.locale "$LOCALE" >/dev/null 2>&1; then
    adb_sh su 0 setprop persist.sys.locale "$LOCALE"
  fi
fi

# Install optional preinstalled APKs (do not abort the whole build if one optional APK fails).
if [[ -n "$APK_DIR" && -d "$APK_DIR" ]]; then
  shopt -s nullglob
  for apk in "$APK_DIR"/*.apk; do
    base="$(basename "$apk")"
    echo "android-provision: installing ${base}"
    if "$ADB" -s "$SERIAL" install -r -g "$apk" >/dev/null 2>&1; then
      echo "android-provision:   OK ${base}"
    else
      echo "android-provision:   WARN failed to install ${base}" >&2
    fi
  done
  shopt -u nullglob
fi

# Pre-compile ART AOT profiles (bounded timeout, non-fatal).
echo "android-provision: running bg-dexopt-job (max ${DEXOPT_TIMEOUT_S}s)"
timeout "${DEXOPT_TIMEOUT_S}s" "$ADB" -s "$SERIAL" shell cmd package bg-dexopt-job >/dev/null 2>&1 || true

# Return to launcher home and let UI settle before saving the snapshot.
adb_sh input keyevent 3
sleep 3

# Probe device capabilities using the repo's own driver.
NODE_BIN="$(command -v node || echo /home/tiger/.local/bin/node)"
echo "android-provision: probing capabilities via driver_android.mjs"
"$NODE_BIN" --input-type=module -e "
  import { probeDeviceCapabilities } from '${REPO_ROOT}/src/driver_android.mjs';
  const caps = await probeDeviceCapabilities({ adbBin: '${ADB}', serial: '${SERIAL}' });
  console.log(JSON.stringify(caps));
  if ('${PLAYSTORE_ENABLED}' === 'yes' && (!caps.has_gms || !caps.has_play_store)) {
    throw new Error('Play Store image missing GMS or Play Store package');
  }
"

# Save named snapshot via gRPC when KVM is active.
if [[ -r /dev/kvm && -w /dev/kvm && -n "$SNAPSHOT" ]]; then
  echo "android-provision: saving gRPC snapshot '${SNAPSHOT}'"
  "$NODE_BIN" --input-type=module -e "
    import { EmulatorGrpcClient } from '${REPO_ROOT}/src/grpc_client.mjs';
    const c = new EmulatorGrpcClient({ grpcUrl: 'http://127.0.0.1:${GRPC_PORT}', adbBin: '${ADB}', adbSerial: '${SERIAL}' });
    const t0 = Date.now();
    const res = await c.saveSnapshot('${SNAPSHOT}');
    c.close?.();
    console.log(JSON.stringify({ snapshot: '${SNAPSHOT}', elapsed_ms: Date.now() - t0, res }));
    if (!res?.success) throw new Error('saveSnapshot failed: ' + (res?.err || 'unknown'));
  "
fi

echo "android-provision: shutting down ${AVD} cleanly"
"$ADB" -s "$SERIAL" emu kill >/dev/null 2>&1 || true
for _ in $(seq 1 40); do
  kill -0 "$EMU_PID" 2>/dev/null || break
  sleep 1
done
if kill -0 "$EMU_PID" 2>/dev/null; then
  echo "android-provision: emulator did not exit cleanly after 40s" >&2
  exit 1
fi
EMU_PID=""
echo "android-provision: DONE ${AVD} -> ${AVD_DIR} (snapshot=${SNAPSHOT})"
