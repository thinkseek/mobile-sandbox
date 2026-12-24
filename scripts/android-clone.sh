#!/usr/bin/env bash
set -euo pipefail

# Clone an isolated Android AVD using QCOW2 CoW backing files (~25ms, ~266MB delta vs 2.3GB base).
# Usage: scripts/android-clone.sh <target_avd_name> [base_avd_name]

TARGET="${1:?usage: android-clone.sh <target_avd_name> [base_avd_name]}"
BASE="${2:-sandbox_u1}"
AVD_ROOT="${MOBILE_SANDBOX_AVD_HOME:-${ANDROID_AVD_HOME:-./data/avd}}"
SDK_ROOT="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-/opt/android-sdk}}"
QEMU_IMG="${MOBILE_SANDBOX_QEMU_IMG:-${SDK_ROOT}/emulator/qemu-img}"

if [[ ! "$TARGET" =~ ^[a-zA-Z0-9_-]{2,40}$ ]]; then
  echo "invalid target AVD name: $TARGET" >&2
  exit 1
fi

BASE_DIR="${AVD_ROOT}/${BASE}.avd"
TGT_DIR="${AVD_ROOT}/${TARGET}.avd"
TGT_INI="${AVD_ROOT}/${TARGET}.ini"

[[ -d "$BASE_DIR" ]] || { echo "base AVD missing: $BASE_DIR" >&2; exit 1; }
[[ -d "$TGT_DIR" ]] && { echo "AVD already exists: $TGT_DIR"; exit 0; }

mkdir -p "$TGT_DIR"
cp "${BASE_DIR}/config.ini" "${TGT_DIR}/config.ini"
for f in userdata.img cache.img encryptionkey.img; do
  [[ -f "${BASE_DIR}/${f}" ]] && cp "${BASE_DIR}/${f}" "${TGT_DIR}/${f}"
done

detect_fmt() {
  local img="$1"
  local fmt
  fmt="$("$QEMU_IMG" info "$img" 2>/dev/null | awk -F': ' '/^file format:/{print $2; exit}')"
  echo "${fmt:-raw}"
}

for img in userdata-qemu.img cache.img encryptionkey.img; do
  if [[ -f "${BASE_DIR}/${img}" ]]; then
    fmt="$(detect_fmt "${BASE_DIR}/${img}")"
    "$QEMU_IMG" create -q -f qcow2 -b "${BASE_DIR}/${img}" -F "$fmt" "${TGT_DIR}/${img}.qcow2"
  fi
done
ln -s "${BASE_DIR}/userdata-qemu.img" "${TGT_DIR}/userdata-qemu.img"

TARGET_API="$(grep -E '^target=' "${AVD_ROOT}/${BASE}.ini" 2>/dev/null | head -n1 | cut -d= -f2- || true)"
TARGET_API="${TARGET_API:-android-34}"
cat > "$TGT_INI" <<EOF
avd.ini.encoding=UTF-8
path=${TGT_DIR}
target=${TARGET_API}
EOF

echo "Cloned ${TARGET} from ${BASE} -> ${TGT_DIR} ($(du -sh "${TGT_DIR}/userdata-qemu.img.qcow2" | cut -f1))"
