#!/usr/bin/env bash
# Reproducible 5-platform VM & Simulator Pool bootstrap for @thinkseek/mobile-sandbox.
# Covers: Android 16.1 (KVM), iOS 27.2 (x86Sim in Debian 13 KVM), macOS 27.3.1 (x86Sim M1 + virtual Metal GPU),
#         Windows 11 24H2 LTSC (KVM + OVMF Secure Boot + swtpm TPM 2.0), Linux (x86_64 KVM + ARM64 aarch64).
# Defaults to --dry-run so it is safe to inspect before applying.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/../.." && pwd -P)"
VM_TOOLS_DIR="${VM_TOOLS_DIR:-/data01/vm-tools}"
PLATFORM="all"
APPLY=0

usage() {
  cat <<'EOF'
Usage: setup-5platforms.sh [--platform android|ios|macos|windows|linux|arm64|all] [--apply] [--vm-tools-dir DIR]

Default mode is --dry-run (prints exact commands & checks prerequisites without mutating host state).
Pass --apply to initialize directories, SSH ed25519 keypair, and user systemd templates.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --platform) PLATFORM="${2:?}"; shift 2 ;;
    --vm-tools-dir) VM_TOOLS_DIR="${2:?}"; shift 2 ;;
    --apply) APPLY=1; shift ;;
    --dry-run) APPLY=0; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "setup-5platforms: unknown arg: $1" >&2; usage >&2; exit 2 ;;
  esac
done

case "$PLATFORM" in
  all|android|ios|macos|windows|linux|arm64) ;;
  *) echo "setup-5platforms: invalid platform: $PLATFORM" >&2; exit 2 ;;
esac

echo "=== @thinkseek/mobile-sandbox 5-Platform Setup (platform=${PLATFORM}, apply=${APPLY}, dir=${VM_TOOLS_DIR}) ==="
echo "Host: $(uname -srm) | KVM: $([[ -r /dev/kvm && -w /dev/kvm ]] && echo rw || echo unavailable)"

if [[ "$APPLY" == "1" ]]; then
  mkdir -p "${VM_TOOLS_DIR}"/{bin,downloads,images,instances,keys,state,files,android-avd,artifacts}
  if [[ ! -f "${VM_TOOLS_DIR}/keys/vm_ed25519" ]]; then
    ssh-keygen -t ed25519 -N "" -f "${VM_TOOLS_DIR}/keys/vm_ed25519" -C "mobile-sandbox-vm-pool" >/dev/null
    chmod 600 "${VM_TOOLS_DIR}/keys/vm_ed25519"
    echo "Generated SSH keypair: ${VM_TOOLS_DIR}/keys/vm_ed25519"
  fi
  if [[ ! -f "${VM_TOOLS_DIR}/keys/vm-agent-token.txt" ]]; then
    python3 -c 'import secrets; print(secrets.token_hex(24))' > "${VM_TOOLS_DIR}/keys/vm-agent-token.txt"
    chmod 600 "${VM_TOOLS_DIR}/keys/vm-agent-token.txt"
    echo "Generated guest agent token: ${VM_TOOLS_DIR}/keys/vm-agent-token.txt"
  fi
  mkdir -p "${HOME}/.config/systemd/user"
  cp "${SCRIPT_DIR}/systemd/vm-pool@.service" "${HOME}/.config/systemd/user/"
  cp "${SCRIPT_DIR}/systemd/vm-android@.service" "${HOME}/.config/systemd/user/"
  systemctl --user daemon-reload || true
  echo "Installed user systemd templates: vm-pool@.service, vm-android@.service"
fi

want() { [[ "$PLATFORM" == "all" || "$PLATFORM" == "$1" ]]; }

if want android; then
  cat <<EOF

[1/5 Android 16.1 (API 36.1) KVM Pool]
  1. Provision golden AVD (API 36.1 Google APIs x86_64) and save gRPC snapshot 'pool_ready':
     ANDROID_SDK_ROOT=\${ANDROID_SDK_ROOT:-/data01/android-dev/sdk} ${REPO_ROOT}/scripts/android-provision.sh
  2. CoW clone 4 persistent slots from golden AVD:
     for i in 1 2 3 4; do
       ${REPO_ROOT}/scripts/android-clone.sh pool_android16_\$i pool_android16_golden \\
         --src-home ${VM_TOOLS_DIR}/android-avd --dst-home ${VM_TOOLS_DIR}/android-avd --with-snapshots --snapshot pool_ready
     done
  3. Enable persistent user systemd services (ADB 5570..5576, gRPC 8570..8576):
     systemctl --user enable --now vm-android@{1..4}.service
EOF
fi

if want linux; then
  cat <<EOF

[2/5 Linux x86_64 Desktop + Nested KVM (vm-11) & Debian 13 Hosts (vm-13, vm-14)]
  1. Clone Debian 12 XFCE+KVM golden (vm-11, SSH 22211, RDP 33911, Agent HTTP 17711):
     ${SCRIPT_DIR}/vm-pool.sh create --id 11 --os linux --golden ${VM_TOOLS_DIR}/images/linux-debian12-golden.qcow2 --size 80G
     # Set VM_EXTRA_FWDS=17711:17711 in instances/vm-11/meta.env; install linux-ui.py -> ~/.local/bin/vm-linux-ui.py & systemd/vm-linux-agent.service inside vm-11
     systemctl --user enable --now vm-pool@11.service
  2. Debian 13 (Trixie, glibc 2.41) host VMs for x86Sim iOS (vm-13, port 7380) & macOS (vm-14, ports 7381/17781/17782):
     ${SCRIPT_DIR}/vm-pool.sh create --id 13 --os linux --golden ${VM_TOOLS_DIR}/images/debian-13-generic-amd64.qcow2 --size 200G
     ${SCRIPT_DIR}/vm-pool.sh create --id 14 --os linux --golden ${VM_TOOLS_DIR}/images/debian-13-generic-amd64.qcow2 --size 200G
     # Set VM_CPUS=32 VM_RAM=64G VM_EXTRA_FWDS=7380:7380 (vm-13) / 7381:7381,17781:17781,17782:17782 (vm-14) in instances/vm-*/meta.env
     # Install macos-agent-bridge.py + systemd/vm-macos-agent-bridge.service inside vm-14
     systemctl --user enable --now vm-pool@13.service vm-pool@14.service
EOF
fi

if want ios; then
  cat <<EOF

[3/5 iOS 27.2 (iPhone 17 Pro) Pool via x86Sim inside vm-13]
  1. Inside Debian 13 VM (vm-13, SSH 127.0.0.1:22213), install x86Sim (>= 0.23.0) and pull iOS 27.2 runtime:
     x86sim setup --accept-eula && x86sim create ios27-base
  2. Install systemd units from ${SCRIPT_DIR}/systemd/{x86sim-pool.service,x86sim-hub-ios.service} into vm-13:/etc/systemd/system/
  3. Enable 4 persistent simulators (ios-1..ios-4) + Web Hub on 127.0.0.1:7380:
     sudo systemctl enable --now x86sim-pool.service x86sim-hub.service
EOF
fi

if want macos; then
  cat <<EOF

[4/5 macOS 27.3.1 (MacBook Air M1) Retail Pool via x86Sim + Virtual Metal GPU inside vm-14]
  1. Inside Debian 13 VM (vm-14, SSH 127.0.0.1:22214), install x86Sim (>= 0.23.0) and create retail macOS 27.3.1 devices:
     X86SIM_RETAIL_GPU=1 x86sim macos create macos-1
     X86SIM_RETAIL_GPU=1 x86sim macos create macos-2
  2. Install systemd units from ${SCRIPT_DIR}/systemd/{x86sim-macos.service,x86sim-hub-macos.service} into vm-14:/etc/systemd/system/
  3. Enable 2 persistent 2560x1600 macOS desktops + Web Hub on 127.0.0.1:7381:
     sudo systemctl enable --now x86sim-macos.service x86sim-hub.service
EOF
fi

if want windows; then
  cat <<EOF

[5/5 Windows 11 24H2 LTSC Enterprise (KVM + OVMF 2022.11 Secure Boot + swtpm TPM 2.0)]
  1. Build unattended provisioning ISO (autounattend.xml + OpenSSH + win-firstboot.ps1 + 5 slirp/KVM mitigations):
     python3 ${SCRIPT_DIR}/build-win11-unattend.py 1
  2. Unattended install on builder VM (vm-20) -> run win-seal-golden.ps1 -> seal read-only 0444 golden qcow2:
     ${SCRIPT_DIR}/vm-pool.sh install --id 20 --os win11 --iso ${VM_TOOLS_DIR}/downloads/win11-ltsc-eval.iso \\
       --unattend-iso ${VM_TOOLS_DIR}/images/win11-unattend.iso --press-boot-key
     ${SCRIPT_DIR}/vm-pool.sh seal --id 20 --out ${VM_TOOLS_DIR}/images/win11-24h2-golden.qcow2
  3. CoW clone 2 persistent slots (win11-21, win11-22; SSH 22221..22222, RDP 33921..33922, Agent HTTP 17721..17722):
     for id in 21 22; do
       ${SCRIPT_DIR}/vm-pool.sh create --id \$id --os win11 --golden ${VM_TOOLS_DIR}/images/win11-24h2-golden.qcow2
       # Set VM_EXTRA_FWDS=177\${id}:17777 in instances/vm-\${id}/meta.env and install win-desktop-agent.ps1 as Session-1 task
     done
     systemctl --user enable --now vm-pool@21.service vm-pool@22.service
EOF
fi

if want arm64; then
  cat <<EOF

[Optional ARM64 Linux (aarch64) Rootless Pool on Remote Node (e.g. n199)]
  1. Provision rootless qemu-system-aarch64 + AAVMF UEFI + Debian 12 arm64 golden qcow2 (0444)
  2. Create persistent slots & enable systemd user units (${SCRIPT_DIR}/systemd/arm64-vm@.service):
     ${SCRIPT_DIR}/arm64-pool.sh create vm-1 && ${SCRIPT_DIR}/arm64-pool.sh create vm-2
     systemctl --user enable --now arm64-vm@1.service arm64-vm@2.service
EOF
fi

cat <<EOF

Verify all 5 platforms live from this repo:
  node ${REPO_ROOT}/src/cli.mjs doctor
  node ${REPO_ROOT}/src/cli.mjs vm status
  npm --prefix ${REPO_ROOT} run e2e:5platforms
EOF
