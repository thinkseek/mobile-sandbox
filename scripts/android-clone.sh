#!/usr/bin/env bash
set -euo pipefail

# Clone an isolated Android AVD from a stopped golden AVD using QCOW2 CoW overlays
# (default, ~25ms delta disk) or isolated --copy (reflink-aware full copy).
# Usage: scripts/android-clone.sh [--copy] [--with-snapshots] [--allow-copy] <target_avd_name> [base_avd_name]

COPY_MODE=0
WITH_SNAPSHOTS=0
ALLOW_COPY=0
POSITIONAL=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --copy) COPY_MODE=1; shift ;;
    --with-snapshots) WITH_SNAPSHOTS=1; shift ;;
    --allow-copy) ALLOW_COPY=1; shift ;;
    -h|--help)
      echo "usage: scripts/android-clone.sh [--copy] [--with-snapshots] [--allow-copy] <target_avd_name> [base_avd_name]" >&2
      exit 0
      ;;
    *) POSITIONAL+=("$1"); shift ;;
  esac
done

TARGET="${POSITIONAL[0]:?usage: android-clone.sh [--copy] [--with-snapshots] [--allow-copy] <target_avd_name> [base_avd_name]}"
BASE="${POSITIONAL[1]:-sandbox_u1}"
AVD_ROOT="${MOBILE_SANDBOX_AVD_HOME:-${ANDROID_AVD_HOME:-./data/avd}}"
SDK_ROOT="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-/opt/android-sdk}}"
QEMU_IMG="${MOBILE_SANDBOX_QEMU_IMG:-${SDK_ROOT}/emulator/qemu-img}"

if [[ ! "$TARGET" =~ ^[a-zA-Z0-9_-]{2,48}$ ]]; then
  echo "invalid target AVD name: $TARGET" >&2
  exit 1
fi

BASE_DIR="${AVD_ROOT}/${BASE}.avd"
TGT_DIR="${AVD_ROOT}/${TARGET}.avd"
TGT_INI="${AVD_ROOT}/${TARGET}.ini"

[[ -d "$BASE_DIR" ]] || { echo "base AVD missing: $BASE_DIR" >&2; exit 1; }
[[ -d "$TGT_DIR" ]] && { echo "AVD already exists: $TGT_DIR"; exit 0; }

# Guard against cloning from a live/locked base AVD to prevent backing-file corruption.
BASE_LOCKED=0
if ps -eo pid=,comm=,args= | awk -v avd="$BASE" '$2 ~ /^(emulator|qemu-system)/ && $0 ~ ("-avd " avd "( |$)") { found=1 } END { exit !found }'; then
  BASE_LOCKED=1
fi
for lockf in "${BASE_DIR}/hardware-qemu.ini.lock" "${BASE_DIR}/multiinstance.lock"; do
  if [[ -f "$lockf/pid" ]]; then
    lpid="$(cat "$lockf/pid" 2>/dev/null || true)"
    if [[ -n "$lpid" ]] && kill -0 "$lpid" 2>/dev/null; then
      BASE_LOCKED=1
    fi
  elif [[ -f "$lockf" ]] && command -v flock >/dev/null 2>&1; then
    if ! flock -n "$lockf" true 2>/dev/null; then
      BASE_LOCKED=1
    fi
  fi
done
if [[ "$BASE_LOCKED" -eq 1 && "$ALLOW_COPY" -ne 1 ]]; then
  echo "android-clone: refusing to clone live/locked base AVD '${BASE}' (${BASE_DIR}); stop it first or pass --allow-copy" >&2
  exit 1
fi

mkdir -p "$TGT_DIR"
cp "${BASE_DIR}/config.ini" "${TGT_DIR}/config.ini"

if [[ "$COPY_MODE" -eq 1 ]]; then
  for f in userdata.img userdata-qemu.img userdata-qemu.img.qcow2 cache.img cache.img.qcow2 encryptionkey.img encryptionkey.img.qcow2 sdcard.img sdcard.img.qcow2; do
    if [[ -f "${BASE_DIR}/${f}" ]]; then
      cp --reflink=auto "${BASE_DIR}/${f}" "${TGT_DIR}/${f}"
    fi
  done
else
  for f in userdata.img cache.img encryptionkey.img sdcard.img; do
    if [[ -f "${BASE_DIR}/${f}" ]]; then
      cp --reflink=auto "${BASE_DIR}/${f}" "${TGT_DIR}/${f}"
    fi
  done

  detect_fmt() {
    local img="$1"
    local fmt
    fmt="$("$QEMU_IMG" info "$img" 2>/dev/null | awk -F': ' '/^file format:/{print $2; exit}')"
    echo "${fmt:-raw}"
  }

  for img in userdata-qemu.img cache.img encryptionkey.img; do
    if [[ -f "${BASE_DIR}/${img}" ]]; then
      # Prefer backing directly against qcow2 delta if base itself is already a qcow2 overlay.
      backing="${BASE_DIR}/${img}"
      if [[ -f "${BASE_DIR}/${img}.qcow2" ]]; then
        backing="${BASE_DIR}/${img}.qcow2"
      fi
      fmt="$(detect_fmt "$backing")"
      "$QEMU_IMG" create -q -f qcow2 -b "$backing" -F "$fmt" "${TGT_DIR}/${img}.qcow2"
    fi
  done
  if [[ -f "${BASE_DIR}/userdata-qemu.img" ]]; then
    ln -s "${BASE_DIR}/userdata-qemu.img" "${TGT_DIR}/userdata-qemu.img"
  fi
fi

if [[ "$WITH_SNAPSHOTS" -eq 1 && -d "${BASE_DIR}/snapshots" ]]; then
  cp --reflink=auto -a "${BASE_DIR}/snapshots" "${TGT_DIR}/snapshots"
fi

TARGET_API="$(grep -E '^target=' "${AVD_ROOT}/${BASE}.ini" 2>/dev/null | head -n1 | cut -d= -f2- || true)"
TARGET_API="${TARGET_API:-android-35}"
cat > "$TGT_INI" <<EOF
avd.ini.encoding=UTF-8
path=${TGT_DIR}
target=${TARGET_API}
EOF

echo "Cloned ${TARGET} from ${BASE} (mode=$([[ "$COPY_MODE" -eq 1 ]] && echo copy || echo cow)) -> ${TGT_DIR} ($(du -sh "$TGT_DIR" | cut -f1))"
