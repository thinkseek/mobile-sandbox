#!/usr/bin/env bash
# Rootless User-Space QEMU + KVM + Golden qcow2 CoW VM Pool Manager (Win10 / Win11 / macOS)
# Zero root required (only /dev/kvm rw access via kvm group).
# Everything lives under /data01/vm-tools (or $VM_TOOLS_DIR).
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
VM_TOOLS_DIR="${VM_TOOLS_DIR:-/data01/vm-tools}"
QMP_CTL="${QMP_CTL:-${SCRIPT_DIR}/qmp-ctl.py}"
QEMU_BIN="${VM_TOOLS_DIR}/bin/qemu-system-x86_64"
QEMU_IMG="${QEMU_IMG:-/usr/bin/qemu-img}"
OVMF_DIR="${VM_TOOLS_DIR}/root/usr/share/OVMF"
OVMF_CODE="${OVMF_CODE:-${OVMF_DIR}/OVMF_CODE_4M.secboot.fd}"
OVMF_VARS_TMPL="${OVMF_VARS_TMPL:-${OVMF_DIR}/OVMF_VARS_4M.ms.fd}"
OVMF_CODE_PLAIN="${OVMF_CODE_PLAIN:-${OVMF_DIR}/OVMF_CODE_4M.fd}"
OVMF_VARS_PLAIN="${OVMF_VARS_PLAIN:-${OVMF_DIR}/OVMF_VARS_4M.fd}"
SWTPM_BIN="${VM_TOOLS_DIR}/bin/swtpm"
INSTANCES_DIR="${VM_TOOLS_DIR}/instances"

usage() {
  cat <<'EOF'
Usage: vm-pool.sh <command> [options]

Commands:
  create   --id <N> --golden <path.qcow2> [--os win11|win10|linux] [--size 250G] [--vars <vars.fd>] [--hostname <name>] [--seed <seed.iso>]
           Creates a sparse CoW qcow2 overlay (cluster_size=65536) and per-VM OVMF vars.fd in seconds.
  install  --id <N> --iso <os.iso> [--virtio-iso <virtio.iso>] [--unattend-iso <unattend.iso>] [--os win11|win10|linux] [--size 250G] [--cpus 8] [--ram 16G] [--press-boot-key]
           Creates a fresh blank disk + boots installer ISO with VNC on 127.0.0.1:(5900+N).
  seal     --id <N> --out <golden.qcow2>
           Compresses a stopped VM disk into a read-only (0444) golden backing image + companion vars.fd.
  start    --id <N> [--cpus 8] [--ram 32G] [--os win11|win10|linux] [--tpm auto|on|off] [--seed <seed.iso>] [--nested]
           Starts instance N with rootless KVM, NVMe aio=native, 1080p VGA, usb-tablet, QMP socket,
           SMBIOS type-11 identity, and slirp localhost ports:
             SSH: 127.0.0.1:(22200+N)  RDP: 127.0.0.1:(33900+N)  VNC: 127.0.0.1:(5900+N)
  stop     --id <N> [--force]
           Clean ACPI powerdown via QMP (or immediate quit with --force) and stops companion swtpm.
  status   [--id <N>]
           Shows running state, PID, OS, and localhost port mappings.
  destroy  --id <N>
           Stops and removes instance N (never touches golden backing image).
EOF
}

die() { echo "vm-pool: error: $*" >&2; exit 1; }
require_id() { [[ "${1:-}" =~ ^[0-9]+$ ]] && (( 10#$1 >= 1 && 10#$1 <= 200 )) || die "invalid --id (expected 1..200)"; }

inst_dir() { echo "${INSTANCES_DIR}/vm-${1}"; }

start_swtpm_if_needed() {
  local id="$1" os="$2" tpm_mode="$3"
  local dir; dir="$(inst_dir "$id")"
  if [[ "$tpm_mode" == "off" ]]; then return 0; fi
  if [[ "$tpm_mode" == "auto" && "$os" != "win11" ]]; then return 0; fi
  if [[ ! -x "$SWTPM_BIN" ]]; then
    if [[ "$tpm_mode" == "on" ]]; then
      die "swtpm not installed at $SWTPM_BIN (required for --tpm on)"
    fi
    echo "vm-pool: warning: swtpm not found at $SWTPM_BIN; starting without TPM 2.0" >&2
    return 0
  fi
  mkdir -p "$dir/tpm"
  rm -f "$dir/tpm/swtpm-sock"
  "$SWTPM_BIN" socket \
    --tpmstate dir="$dir/tpm" \
    --ctrl type=unixio,path="$dir/tpm/swtpm-sock" \
    --tpm2 \
    --daemon \
    --pid file="$dir/tpm/swtpm.pid" \
    --log file="$dir/tpm/swtpm.log"
  for _ in $(seq 1 30); do
    [[ -S "$dir/tpm/swtpm-sock" ]] && return 0
    sleep 0.1
  done
  die "swtpm failed to bind $dir/tpm/swtpm-sock"
}

stop_swtpm() {
  local dir="$1"
  if [[ -f "$dir/tpm/swtpm.pid" ]]; then
    local pid; pid="$(cat "$dir/tpm/swtpm.pid" 2>/dev/null || true)"
    [[ -n "$pid" ]] && kill "$pid" 2>/dev/null || true
    rm -f "$dir/tpm/swtpm.pid" "$dir/tpm/swtpm-sock"
  fi
}

cmd="${1:-help}"
shift || true

case "$cmd" in
  -h|--help|help) usage; exit 0 ;;

  create)
    id="" golden="" os="win11" size="" vars_src="" hostname="" seed_iso=""
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --id) id="$2"; shift 2 ;;
        --golden) golden="$2"; shift 2 ;;
        --os) os="$2"; shift 2 ;;
        --size) size="$2"; shift 2 ;;
        --vars) vars_src="$2"; shift 2 ;;
        --hostname) hostname="$2"; shift 2 ;;
        --seed) seed_iso="$2"; shift 2 ;;
        *) die "unknown arg: $1" ;;
      esac
    done
    require_id "$id"
    [[ -f "$golden" ]] || die "golden image not found: $golden"
    golden="$(readlink -f "$golden")"
    if [[ -z "$size" ]]; then
      if [[ "$os" == "linux" ]]; then size="60G"; else size="250G"; fi
    fi
    dir="$(inst_dir "$id")"
    [[ ! -e "$dir" ]] || die "instance already exists: $dir"
    mkdir -p "$dir"
    "$QEMU_IMG" create -f qcow2 -o cluster_size=65536 -b "$golden" -F qcow2 "$dir/disk.qcow2" "$size"
    if [[ -n "$vars_src" ]]; then
      cp "$vars_src" "$dir/vars.fd"
    elif [[ -f "${golden%.qcow2}.vars.fd" ]]; then
      cp "${golden%.qcow2}.vars.fd" "$dir/vars.fd"
    elif [[ "$os" == "linux" ]]; then
      cp "$OVMF_VARS_PLAIN" "$dir/vars.fd"
    else
      cp "$OVMF_VARS_TMPL" "$dir/vars.fd"
    fi
    chmod 644 "$dir/vars.fd"
    if [[ -n "$seed_iso" ]]; then
      [[ -f "$seed_iso" ]] || die "seed ISO not found: $seed_iso"
      cp "$seed_iso" "$dir/seed.iso"
    fi
    uuid="$(cat /proc/sys/kernel/random/uuid)"
    [[ -n "$hostname" ]] || hostname="$(printf '%s-%03d' "$os" "$id")"
    cat > "$dir/meta.env" <<EOF
VM_ID=$id
VM_OS=$os
VM_HOSTNAME=$hostname
VM_UUID=$uuid
VM_GOLDEN=$golden
EOF
    echo "Created vm-$id ($os, hostname=$hostname, uuid=$uuid, size=$size) backed by $golden"
    ;;

  install)
    id="" iso="" virtio_iso="" unattend_iso="" os="win11" size="250G" cpus="8" ram="16G" tpm_mode="auto" press_boot_key=0
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --id) id="$2"; shift 2 ;;
        --iso) iso="$2"; shift 2 ;;
        --virtio-iso) virtio_iso="$2"; shift 2 ;;
        --unattend-iso) unattend_iso="$2"; shift 2 ;;
        --os) os="$2"; shift 2 ;;
        --size) size="$2"; shift 2 ;;
        --cpus) cpus="$2"; shift 2 ;;
        --ram) ram="$2"; shift 2 ;;
        --tpm) tpm_mode="$2"; shift 2 ;;
        --press-boot-key) press_boot_key=1; shift ;;
        *) die "unknown arg: $1" ;;
      esac
    done
    require_id "$id"
    [[ -f "$iso" ]] || die "ISO not found: $iso"
    dir="$(inst_dir "$id")"
    mkdir -p "$dir"
    [[ -f "$dir/disk.qcow2" ]] || "$QEMU_IMG" create -f qcow2 -o cluster_size=65536 "$dir/disk.qcow2" "$size"
    if [[ "$os" == "linux" ]]; then
      code_fd="$OVMF_CODE_PLAIN"
      [[ -f "$dir/vars.fd" ]] || { cp "$OVMF_VARS_PLAIN" "$dir/vars.fd"; chmod 644 "$dir/vars.fd"; }
      machine_arg="q35,accel=kvm"
      cpu_arg="host"
    else
      code_fd="$OVMF_CODE"
      [[ -f "$dir/vars.fd" ]] || { cp "$OVMF_VARS_TMPL" "$dir/vars.fd"; chmod 644 "$dir/vars.fd"; }
      machine_arg="q35,accel=kvm,smm=on"
      cpu_arg="host,hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_time,hv_vpindex,hv_synic,hv_stimer,hv_tlbflush,hv_ipi,hv_frequencies,hv_stimer_direct,hv_reset,hv_runtime"
    fi
    uuid="$(cat /proc/sys/kernel/random/uuid)"
    hostname="$(printf '%s-golden-%03d' "$os" "$id")"
    cat > "$dir/meta.env" <<EOF
VM_ID=$id
VM_OS=$os
VM_HOSTNAME=$hostname
VM_UUID=$uuid
VM_GOLDEN=installer
EOF
    start_swtpm_if_needed "$id" "$os" "$tpm_mode"
    ssh_port=$((22200 + id))
    rdp_port=$((33900 + id))
    vnc_disp=$((id))
    extra_args=()
    [[ -n "$unattend_iso" ]] && extra_args+=(-drive "file=$unattend_iso,media=cdrom,readonly=on")
    [[ -n "$virtio_iso" ]] && extra_args+=(-drive "file=$virtio_iso,media=cdrom,readonly=on")
    [[ -S "$dir/tpm/swtpm-sock" ]] && extra_args+=(-chardev "socket,id=chrtpm,path=$dir/tpm/swtpm-sock" -tpmdev "emulator,id=tpm0,chardev=chrtpm" -device "tpm-crb,tpmdev=tpm0")
    rm -f "$dir/qmp.sock"
    "$QEMU_BIN" \
      -name "$hostname" \
      -machine "$machine_arg" \
      -cpu "$cpu_arg" \
      -smp "cpus=${cpus},sockets=1,cores=${cpus},threads=1" -m "$ram" \
      -global ICH9-LPC.disable_s3=1 \
      -drive "if=pflash,format=raw,readonly=on,file=$code_fd" \
      -drive "if=pflash,format=raw,file=$dir/vars.fd" \
      -drive "file=$dir/disk.qcow2,format=qcow2,if=ide,cache=none,aio=native,discard=unmap,detect-zeroes=unmap" \
      -drive "file=$iso,media=cdrom,readonly=on" \
      -boot order=dc \
      -device VGA,vgamem_mb=64,edid=on,xres=1920,yres=1080 \
      -usb -device usb-tablet \
      -netdev "user,id=net0,ipv4=on,ipv6=on,hostfwd=tcp:127.0.0.1:${ssh_port}-:22,hostfwd=tcp:127.0.0.1:${rdp_port}-:3389" \
      -device e1000e,netdev=net0 \
      -smbios "type=11,value=hostname=${hostname},value=id=${uuid}" \
      -vnc "127.0.0.1:${vnc_disp}" \
      -qmp "unix:${dir}/qmp.sock,server,nowait" \
      -serial "file:${dir}/serial.log" \
      -daemonize -pidfile "$dir/qemu.pid" \
      "${extra_args[@]}"
    if [[ "$press_boot_key" == "1" ]]; then
      for _ in $(seq 1 12); do
        sleep 0.7
        python3 "$QMP_CTL" "$dir/qmp.sock" key spc >/dev/null 2>&1 || true
      done
    fi
    echo "Installer VM vm-$id started: VNC=127.0.0.1:$((5900 + vnc_disp)) SSH=127.0.0.1:${ssh_port} RDP=127.0.0.1:${rdp_port} QMP=$dir/qmp.sock"
    ;;

  start|run)
    run_mode="$cmd"
    id="" cpus="" ram="" os="" tpm_mode="auto" seed_iso="" nested="" extra_fwds=""
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --id) id="$2"; shift 2 ;;
        --cpus) cpus="$2"; shift 2 ;;
        --ram) ram="$2"; shift 2 ;;
        --os) os="$2"; shift 2 ;;
        --tpm) tpm_mode="$2"; shift 2 ;;
        --seed) seed_iso="$2"; shift 2 ;;
        --nested) nested="1"; shift ;;
        --extra-fwds) extra_fwds="$2"; shift 2 ;;
        *) die "unknown arg: $1" ;;
      esac
    done
    require_id "$id"
    dir="$(inst_dir "$id")"
    [[ -f "$dir/meta.env" ]] || die "instance not found: $dir (run create first)"
    # shellcheck disable=SC1091
    source "$dir/meta.env"
    [[ -n "$os" ]] || os="${VM_OS:-win11}"
    [[ -n "$cpus" ]] || cpus="${VM_CPUS:-8}"
    [[ -n "$ram" ]] || ram="${VM_RAM:-16G}"
    [[ -n "$nested" ]] || nested="${VM_NESTED:-0}"
    [[ -n "$extra_fwds" ]] || extra_fwds="${VM_EXTRA_FWDS:-}"
    virtio_mode="${VM_VIRTIO:-0}"
    vga_mode="${VM_VGA:-}"
    if [[ -f "$dir/qemu.pid" ]] && kill -0 "$(cat "$dir/qemu.pid")" 2>/dev/null; then
      die "vm-$id already running (pid $(cat "$dir/qemu.pid"))"
    fi
    start_swtpm_if_needed "$id" "$os" "$tpm_mode"
    ssh_port=$((22200 + id))
    rdp_port=$((33900 + id))
    vnc_disp=$((id))
    netdev_arg="user,id=net0,ipv4=on,ipv6=on,hostfwd=tcp:127.0.0.1:${ssh_port}-:22,hostfwd=tcp:127.0.0.1:${rdp_port}-:3389"
    if [[ -n "$extra_fwds" ]]; then
      IFS=',' read -r -a fwd_pairs <<< "$extra_fwds"
      for pair in "${fwd_pairs[@]}"; do
        [[ -n "$pair" ]] || continue
        hp="${pair%%:*}"
        gp="${pair#*:}"
        netdev_arg+=",hostfwd=tcp:127.0.0.1:${hp}-:${gp}"
      done
    fi
    extra_args=()
    drive_args=()
    if [[ "$os" == "linux" ]]; then
      code_fd="$OVMF_CODE_PLAIN"
      machine_arg="q35,accel=kvm"
      if [[ "$nested" == "1" ]]; then
        cpu_arg="host,+vmx"
      else
        cpu_arg="host"
      fi
      # Dedicated IOThread + multi-queue virtio-blk + hardware virtio-rng for low-latency Linux guests
      drive_args=(
        -object "iothread,id=iothread0"
        -drive "file=$dir/disk.qcow2,format=qcow2,if=none,id=hd0,cache=none,aio=native,discard=unmap,detect-zeroes=unmap"
        -device "virtio-blk-pci,drive=hd0,iothread=iothread0,num-queues=4,bootindex=1"
        -object "rng-random,filename=/dev/urandom,id=rng0"
        -device "virtio-rng-pci,rng=rng0"
      )
      net_dev="virtio-net-pci"
      [[ -n "$vga_mode" ]] || vga_mode="virtio"
      [[ -n "$seed_iso" ]] && extra_args+=(-drive "file=$seed_iso,media=cdrom,readonly=on")
      [[ -z "$seed_iso" && -f "$dir/seed.iso" ]] && extra_args+=(-drive "file=$dir/seed.iso,media=cdrom,readonly=on")
    else
      code_fd="$OVMF_CODE"
      machine_arg="q35,accel=kvm,smm=on"
      cpu_arg="host,hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_time,hv_vpindex,hv_synic,hv_stimer,hv_tlbflush,hv_ipi,hv_frequencies,hv_stimer_direct,hv_reset,hv_runtime"
      if [[ "$virtio_mode" == "1" ]]; then
        drive_args=(
          -object "iothread,id=iothread0"
          -drive "file=$dir/disk.qcow2,format=qcow2,if=none,id=hd0,cache=none,aio=native,discard=unmap,detect-zeroes=unmap"
          -device "virtio-blk-pci,drive=hd0,iothread=iothread0,num-queues=4,bootindex=1"
          -object "rng-random,filename=/dev/urandom,id=rng0"
          -device "virtio-rng-pci,rng=rng0"
        )
        net_dev="virtio-net-pci"
        [[ -n "$vga_mode" ]] || vga_mode="virtio"
      elif [[ "$virtio_mode" == "probe" ]]; then
        [[ -f "$dir/virtio-probe.img" ]] || "$QEMU_IMG" create -f raw "$dir/virtio-probe.img" 1M >/dev/null
        drive_args=(
          -object "iothread,id=iothread0"
          -drive "file=$dir/disk.qcow2,format=qcow2,if=ide,cache=none,aio=native,discard=unmap,detect-zeroes=unmap"
          -drive "file=$dir/virtio-probe.img,format=raw,if=none,id=vprobe0"
          -device "virtio-blk-pci,drive=vprobe0,iothread=iothread0"
          -object "rng-random,filename=/dev/urandom,id=rng0"
          -device "virtio-rng-pci,rng=rng0"
        )
        net_dev="virtio-net-pci"
        [[ -n "$vga_mode" ]] || vga_mode="virtio"
      else
        drive_args=(
          -drive "file=$dir/disk.qcow2,format=qcow2,if=ide,cache=none,aio=native,discard=unmap,detect-zeroes=unmap"
        )
        net_dev="e1000e"
        [[ -n "$vga_mode" ]] || vga_mode="std"
      fi
    fi
    if [[ "$vga_mode" == "virtio" ]]; then
      vga_arg="virtio-vga,edid=on,xres=1920,yres=1080,max_hostmem=268435456"
    else
      vga_arg="VGA,vgamem_mb=64,edid=on,xres=1920,yres=1080"
    fi
    [[ -S "$dir/tpm/swtpm-sock" ]] && extra_args+=(-chardev "socket,id=chrtpm,path=$dir/tpm/swtpm-sock" -tpmdev "emulator,id=tpm0,chardev=chrtpm" -device "tpm-crb,tpmdev=tpm0")
    rm -f "$dir/qmp.sock"
    qemu_cmd=(
      "$QEMU_BIN"
      -name "$VM_HOSTNAME"
      -machine "$machine_arg"
      -cpu "$cpu_arg"
      -smp "cpus=${cpus},sockets=1,cores=${cpus},threads=1" -m "$ram"
      -global ICH9-LPC.disable_s3=1
      -drive "if=pflash,format=raw,readonly=on,file=$code_fd"
      -drive "if=pflash,format=raw,file=$dir/vars.fd"
      "${drive_args[@]}"
      -device "$vga_arg"
      -usb -device usb-tablet
      -netdev "$netdev_arg"
      -device "${net_dev},netdev=net0"
      -smbios "type=11,value=hostname=${VM_HOSTNAME},value=id=${VM_UUID}"
      -vnc "127.0.0.1:${vnc_disp}"
      -qmp "unix:${dir}/qmp.sock,server,nowait"
      -serial "file:${dir}/serial.log"
      -pidfile "$dir/qemu.pid"
      "${extra_args[@]}"
    )
    if [[ "$run_mode" == "run" ]]; then
      cleanup_run() {
        stop_swtpm "$dir"
        rm -f "$dir/qemu.pid" "$dir/qmp.sock"
      }
      trap cleanup_run EXIT
      "${qemu_cmd[@]}"
    else
      "${qemu_cmd[@]}" -daemonize
      echo "Started vm-$id ($os, $cpus vCPU, $ram): SSH=127.0.0.1:${ssh_port} RDP=127.0.0.1:${rdp_port} VNC=127.0.0.1:$((5900 + vnc_disp)) QMP=$dir/qmp.sock"
    fi
    ;;

  stop)
    id="" force=0
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --id) id="$2"; shift 2 ;;
        --force) force=1; shift ;;
        *) die "unknown arg: $1" ;;
      esac
    done
    require_id "$id"
    dir="$(inst_dir "$id")"
    if [[ -S "$dir/qmp.sock" ]]; then
      if [[ "$force" == "1" ]]; then
        python3 "$QMP_CTL" "$dir/qmp.sock" quit || true
      else
        python3 "$QMP_CTL" "$dir/qmp.sock" powerdown || true
        for _ in $(seq 1 30); do
          if [[ ! -f "$dir/qemu.pid" ]] || ! kill -0 "$(cat "$dir/qemu.pid")" 2>/dev/null; then
            break
          fi
          sleep 1
        done
      fi
    fi
    if [[ -f "$dir/qemu.pid" ]]; then
      pid="$(cat "$dir/qemu.pid" 2>/dev/null || true)"
      [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null && kill "$pid" 2>/dev/null || true
      rm -f "$dir/qemu.pid"
    fi
    rm -f "$dir/qmp.sock"
    stop_swtpm "$dir"
    echo "Stopped vm-$id"
    ;;

  seal)
    id="" out=""
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --id) id="$2"; shift 2 ;;
        --out) out="$2"; shift 2 ;;
        *) die "unknown arg: $1" ;;
      esac
    done
    require_id "$id"
    [[ -n "$out" ]] || die "--out <golden.qcow2> is required"
    dir="$(inst_dir "$id")"
    if [[ -f "$dir/qemu.pid" ]] && kill -0 "$(cat "$dir/qemu.pid")" 2>/dev/null; then
      die "vm-$id is still running; stop it before sealing"
    fi
    mkdir -p "$(dirname "$out")"
    "$QEMU_IMG" convert -c -O qcow2 -o cluster_size=65536 "$dir/disk.qcow2" "$out"
    cp "$dir/vars.fd" "${out%.qcow2}.vars.fd"
    chmod 444 "$out" "${out%.qcow2}.vars.fd"
    ls -lh "$out" "${out%.qcow2}.vars.fd"
    ;;

  status)
    id=""
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --id) id="$2"; shift 2 ;;
        *) die "unknown arg: $1" ;;
      esac
    done
    shopt -s nullglob
    targets=()
    if [[ -n "$id" ]]; then
      targets=("$(inst_dir "$id")")
    else
      targets=("${INSTANCES_DIR}"/vm-*)
    fi
    for d in "${targets[@]}"; do
      [[ -f "$d/meta.env" ]] || continue
      # shellcheck disable=SC1091
      source "$d/meta.env"
      state="stopped"
      pid="-"
      if [[ -f "$d/qemu.pid" ]] && kill -0 "$(cat "$d/qemu.pid")" 2>/dev/null; then
        state="running"
        pid="$(cat "$d/qemu.pid")"
      fi
      printf "vm-%-3s  %-7s  pid=%-8s  os=%-6s  ssh=127.0.0.1:%-5d  rdp=127.0.0.1:%-5d  vnc=127.0.0.1:%-4d  host=%s\n" \
        "$VM_ID" "$state" "$pid" "$VM_OS" "$((22200 + VM_ID))" "$((33900 + VM_ID))" "$((5900 + VM_ID))" "$VM_HOSTNAME"
    done
    ;;

  destroy)
    id=""
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --id) id="$2"; shift 2 ;;
        *) die "unknown arg: $1" ;;
      esac
    done
    require_id "$id"
    "$0" stop --id "$id" --force >/dev/null 2>&1 || true
    dir="$(inst_dir "$id")"
    python3 -c 'import shutil, sys; shutil.rmtree(sys.argv[1], ignore_errors=True)' "$dir"
    echo "Destroyed vm-$id"
    ;;

  *)
    usage >&2
    exit 2
    ;;
esac
