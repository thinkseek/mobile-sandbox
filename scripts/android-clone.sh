#!/usr/bin/env bash
set -euo pipefail

# Clone an isolated Android AVD from a stopped golden AVD using QCOW2 CoW overlays
# (default, ~25ms delta disk) or isolated --copy (reflink-aware full copy).
# Usage: scripts/android-clone.sh [--copy] [--with-snapshots] [--snapshot NAME] [--allow-copy] [--src-home DIR] [--dst-home DIR] <target_avd_name> [base_avd_name]

COPY_MODE=0
WITH_SNAPSHOTS=0
SNAPSHOT=""
ALLOW_COPY=0
SRC_HOME=""
DST_HOME=""
POSITIONAL=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --copy) COPY_MODE=1; shift ;;
    --with-snapshots) WITH_SNAPSHOTS=1; shift ;;
    --snapshot) SNAPSHOT="$2"; shift 2 ;;
    --allow-copy) ALLOW_COPY=1; shift ;;
    --src-home) SRC_HOME="$2"; shift 2 ;;
    --dst-home) DST_HOME="$2"; shift 2 ;;
    -h|--help)
      echo "usage: scripts/android-clone.sh [--copy] [--with-snapshots] [--snapshot NAME] [--allow-copy] [--src-home DIR] [--dst-home DIR] <target_avd_name> [base_avd_name]" >&2
      exit 0
      ;;
    *) POSITIONAL+=("$1"); shift ;;
  esac
done

TARGET="${POSITIONAL[0]:?usage: android-clone.sh [--copy] [--with-snapshots] [--snapshot NAME] [--allow-copy] [--src-home DIR] [--dst-home DIR] <target_avd_name> [base_avd_name]}"
BASE="${POSITIONAL[1]:-sandbox_u1}"
AVD_ROOT="${MOBILE_SANDBOX_AVD_HOME:-${ANDROID_AVD_HOME:-./data/avd}}"
SRC_HOME="${SRC_HOME:-$AVD_ROOT}"
DST_HOME="${DST_HOME:-$AVD_ROOT}"
SDK_ROOT="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-/opt/android-sdk}}"
QEMU_IMG="${MOBILE_SANDBOX_QEMU_IMG:-${SDK_ROOT}/emulator/qemu-img}"

if [[ ! "$TARGET" =~ ^[a-zA-Z0-9_-]{2,48}$ ]]; then
  echo "invalid target AVD name: $TARGET" >&2
  exit 1
fi
if [[ ! "$BASE" =~ ^[a-zA-Z0-9_-]{2,48}$ ]]; then
  echo "invalid base AVD name: $BASE" >&2
  exit 1
fi
if [[ -n "$SNAPSHOT" && ! "$SNAPSHOT" =~ ^[a-zA-Z0-9_-]{1,40}$ ]]; then
  echo "invalid snapshot name: $SNAPSHOT" >&2
  exit 1
fi
if [[ -n "$SNAPSHOT" && "$WITH_SNAPSHOTS" -ne 1 ]]; then
  echo "android-clone: --snapshot requires --with-snapshots" >&2
  exit 1
fi

[[ -d "$SRC_HOME" ]] || { echo "source AVD home missing: $SRC_HOME" >&2; exit 1; }
mkdir -p "$DST_HOME"
SRC_HOME_ABS="$(cd "$SRC_HOME" && pwd)"
DST_HOME_ABS="$(cd "$DST_HOME" && pwd)"

BASE_DIR="${SRC_HOME_ABS}/${BASE}.avd"
TGT_DIR="${DST_HOME_ABS}/${TARGET}.avd"
TGT_INI="${DST_HOME_ABS}/${TARGET}.ini"

[[ -d "$BASE_DIR" ]] || { echo "base AVD missing: $BASE_DIR" >&2; exit 1; }
if [[ "$WITH_SNAPSHOTS" -eq 1 && -n "$SNAPSHOT" && ! -d "${BASE_DIR}/snapshots/${SNAPSHOT}" ]]; then
  echo "android-clone: requested snapshot '${SNAPSHOT}' missing under ${BASE_DIR}/snapshots/" >&2
  exit 1
fi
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
    if ! flock -sn "$lockf" true 2>/dev/null; then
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

if [[ "$WITH_SNAPSHOTS" -eq 1 ]]; then
  for meta in qemu-version.txt version_num.cache bootcompleted.ini emulator-user.ini hardware-qemu.ini; do
    if [[ -f "${BASE_DIR}/${meta}" ]]; then
      cp -p "${BASE_DIR}/${meta}" "${TGT_DIR}/${meta}"
    fi
  done
fi

if [[ "$COPY_MODE" -eq 1 ]]; then
  for f in userdata.img userdata-qemu.img userdata-qemu.img.qcow2 cache.img cache.img.qcow2 encryptionkey.img encryptionkey.img.qcow2 sdcard.img sdcard.img.qcow2; do
    if [[ -f "${BASE_DIR}/${f}" ]]; then
      cp --reflink=auto "${BASE_DIR}/${f}" "${TGT_DIR}/${f}"
    fi
  done
else
  for f in userdata.img cache.img encryptionkey.img sdcard.img; do
    if [[ -f "${BASE_DIR}/${f}" ]]; then
      if [[ "$f" == "sdcard.img" && "$WITH_SNAPSHOTS" -eq 1 && -f "${BASE_DIR}/sdcard.img.qcow2" ]]; then
        ln -s "${BASE_DIR}/sdcard.img" "${TGT_DIR}/sdcard.img"
      else
        cp --reflink=auto "${BASE_DIR}/${f}" "${TGT_DIR}/${f}"
      fi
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
      if [[ "$WITH_SNAPSHOTS" -eq 1 && -f "${BASE_DIR}/${img}.qcow2" ]]; then
        # Preserve internal QCOW2 snapshot tags (e.g. pa_ready) when cloning with snapshots.
        cp --reflink=auto "${BASE_DIR}/${img}.qcow2" "${TGT_DIR}/${img}.qcow2"
      else
        # Prefer backing directly against qcow2 delta if base itself is already a qcow2 overlay.
        backing="${BASE_DIR}/${img}"
        if [[ -f "${BASE_DIR}/${img}.qcow2" ]]; then
          backing="${BASE_DIR}/${img}.qcow2"
        fi
        fmt="$(detect_fmt "$backing")"
        "$QEMU_IMG" create -q -f qcow2 -b "$backing" -F "$fmt" "${TGT_DIR}/${img}.qcow2"
      fi
    fi
  done
  if [[ "$WITH_SNAPSHOTS" -eq 1 && -f "${BASE_DIR}/sdcard.img.qcow2" ]]; then
    cp --reflink=auto "${BASE_DIR}/sdcard.img.qcow2" "${TGT_DIR}/sdcard.img.qcow2"
  fi
  if [[ -f "${BASE_DIR}/userdata-qemu.img" ]]; then
    ln -s "${BASE_DIR}/userdata-qemu.img" "${TGT_DIR}/userdata-qemu.img"
  fi
fi

if [[ "$WITH_SNAPSHOTS" -eq 1 ]]; then
  if [[ -n "$SNAPSHOT" ]]; then
    mkdir -p "${TGT_DIR}/snapshots"
    cp --reflink=auto -a "${BASE_DIR}/snapshots/${SNAPSHOT}" "${TGT_DIR}/snapshots/${SNAPSHOT}"
  elif [[ -d "${BASE_DIR}/snapshots" ]]; then
    cp --reflink=auto -a "${BASE_DIR}/snapshots" "${TGT_DIR}/snapshots"
  fi
fi

# Rewrite AVD identity and absolute paths in cloned ini files so QEMU accepts copied
# QCOW2 overlays and internal snapshots (e.g. pa_ready) instead of wiping cache.img.qcow2.
NODE_BIN="$(command -v node || true)"
if [[ -z "$NODE_BIN" && -x "${HOME}/.local/bin/node" ]]; then
  NODE_BIN="${HOME}/.local/bin/node"
fi
if [[ "$WITH_SNAPSHOTS" -eq 1 && ( -z "$NODE_BIN" || ! -x "$NODE_BIN" ) ]]; then
  echo "android-clone: node binary required to rewrite snapshot ini paths" >&2
  exit 1
fi
if [[ -n "$NODE_BIN" && -x "$NODE_BIN" ]]; then
  "$NODE_BIN" -e '
    const fs = require("node:fs");
    const path = require("node:path");
    const [baseDir, tgtDir, targetName] = process.argv.slice(1);
    const rewrite = (file, { updateId = false } = {}) => {
      if (!fs.existsSync(file)) return;
      let txt = fs.readFileSync(file, "utf8");
      txt = txt.split(baseDir).join(tgtDir);
      txt = txt.replace(/^avd\.name\s*=.*$/m, `avd.name = ${targetName}`);
      if (updateId) txt = txt.replace(/^avd\.id\s*=.*$/m, `avd.id = ${targetName}`);
      fs.writeFileSync(file, txt, "utf8");
    };
    rewrite(path.join(tgtDir, "config.ini"), { updateId: true });
    rewrite(path.join(tgtDir, "hardware-qemu.ini"));
    const snapsDir = path.join(tgtDir, "snapshots");
    if (fs.existsSync(snapsDir)) {
      for (const entry of fs.readdirSync(snapsDir, { withFileTypes: true })) {
        if (entry.isDirectory()) rewrite(path.join(snapsDir, entry.name, "hardware.ini"));
      }
    }
  ' "$BASE_DIR" "$TGT_DIR" "$TARGET"
fi

TARGET_API="$(grep -E '^target=' "${SRC_HOME_ABS}/${BASE}.ini" 2>/dev/null | head -n1 | cut -d= -f2- || true)"
TARGET_API="${TARGET_API:-android-35}"
cat > "$TGT_INI" <<EOF
avd.ini.encoding=UTF-8
path=${TGT_DIR}
target=${TARGET_API}
EOF

echo "Cloned ${TARGET} from ${BASE} (mode=$([[ "$COPY_MODE" -eq 1 ]] && echo copy || echo cow)) -> ${TGT_DIR} ($(du -sh "$TGT_DIR" | cut -f1))"
