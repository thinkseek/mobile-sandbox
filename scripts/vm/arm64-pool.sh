#!/usr/bin/env bash
# =============================================================================
# arm64-pool.sh — rootless ARM64 (aarch64) Linux VM pool manager
#
# Manages lightweight copy-on-write Debian 12 ARM64 VMs entirely under
# /data00/vm-tools using the locally extracted QEMU + AAVMF UEFI firmware.
# No root privileges are needed and nothing is installed on the host.
#
# Commands:
#   create   <vm-N>          Create CoW overlay disk, UEFI var store, cloud-init seed
#   start    <vm-N>          Boot the VM (daemonized)
#   run      <vm-N>          Boot the VM in the foreground (for systemd)
#   stop     <vm-N>          Gracefully power off the VM
#   status   [<vm-N>]        Show pool summary or details for one instance
#   destroy  <vm-N>          Stop (if running) and delete the instance directory
#   ssh      <vm-N> [cmd]    SSH into the VM as tiger using the pool key
#   wait-ssh <vm-N> [secs]   Wait until SSH is answering (default 180s)
#
# Instance names are vm-<id> (id >= 1).  SSH is forwarded to the host at
# 127.0.0.1:$((22300 + id)); the QMP socket, serial log and pidfile all live
# in /data00/vm-tools/instances/<vm-N>/.
# =============================================================================
set -euo pipefail

VM_TOOLS="${VM_TOOLS:-/data00/vm-tools}"
QEMU="${QEMU_BIN:-$VM_TOOLS/bin/qemu-system-aarch64}"
QEMU_IMG="${QEMU_IMG:-$VM_TOOLS/bin/qemu-img}"
CLOUD_LOCALDS="${CLOUD_LOCALDS:-$(command -v cloud-localds || true)}"
AAVMF_DIR="$VM_TOOLS/root/usr/share/AAVMF"
AAVMF_CODE="$AAVMF_DIR/AAVMF_CODE.fd"
AAVMF_VARS="$AAVMF_DIR/AAVMF_VARS.fd"
GOLDEN_IMAGE="${GOLDEN_IMAGE:-$VM_TOOLS/images/linux-arm64-golden.qcow2}"
SSH_KEY="${SSH_KEY:-$VM_TOOLS/keys/vm_ed25519}"
INSTANCES_DIR="${INSTANCES_DIR:-$VM_TOOLS/instances}"
TMP_DIR="${TMP_DIR:-$VM_TOOLS/.tmp}"
PORT_BASE="${PORT_BASE:-22300}"
VM_DISK_SIZE="${VM_DISK_SIZE:-40G}"
VM_CPUS="${VM_CPUS:-16}"
VM_MEMORY="${VM_MEMORY:-16G}"
TCG_TB_SIZE="${TCG_TB_SIZE:-1024}"
STOP_TIMEOUT="${STOP_TIMEOUT:-60}"
SSH_USER="${SSH_USER:-tiger}"

info() { echo "arm64-pool: $*"; }
die()  { echo "arm64-pool: ERROR: $*" >&2; exit 1; }

usage() {
    cat <<EOF
Usage: $(basename "$0") <command> [args]

Commands:
  create    <vm-N>          Create a new instance (CoW disk, vars.fd, seed.iso)
  start     <vm-N>          Start the instance (QEMU daemonized, TCG multi-thread)
  run       <vm-N>          Run the instance in the foreground (no daemonize;
                            for systemd Type=simple supervision)
  stop      <vm-N>          Gracefully power off the instance
  status    [<vm-N>]        Show all instances, or details of one instance
  destroy   <vm-N>          Stop and delete the instance (all files under it)
  ssh       <vm-N> [cmd...] Run a command (or open a shell) in the instance as $SSH_USER
  wait-ssh  <vm-N> [secs]   Wait up to <secs> (default 180) for SSH readiness

Instance naming:
  vm-<id> where id >= 1; SSH is exposed on 127.0.0.1:\$((PORT_BASE + id))
  (PORT_BASE=$PORT_BASE), e.g. vm-1 -> 127.0.0.1:22301.

Pool layout (all under $VM_TOOLS):
  bin/       qemu-system-aarch64 and qemu-img wrappers
  root/      extracted Debian 12 packages (QEMU, AAVMF firmware, shared libs)
  images/    linux-arm64-golden.qcow2 (read-only 40G backing image)
  instances/ per-VM directory: disk.qcow2, seed.iso, vars.fd, qemu.pid,
             qmp.sock, serial.log, user-data, meta-data, instance.env
  keys/      vm_ed25519 / vm_ed25519.pub (pool SSH key, no passphrase)
  scripts/   arm64-pool.sh (this script)
EOF
}

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
require_file() { [ -e "$1" ] || die "required path missing: $1"; }
require_exec() { [ -x "$1" ] || die "required executable missing: $1"; }

validate_name() {
    local name="${1:-}"
    [[ "$name" =~ ^vm-([1-9][0-9]*)$ ]] \
        || die "invalid instance name '${name}': expected vm-<id> with id >= 1 (e.g. vm-1)"
    local id="${BASH_REMATCH[1]}"
    (( id <= 9999 )) || die "instance id $id is too large (max 9999)"
}

vm_id()        { echo "${1#vm-}"; }
vm_port()      { echo $(( PORT_BASE + $(vm_id "$1") )); }
instance_dir() { echo "$INSTANCES_DIR/$1"; }

check_pool() {
    require_exec "$QEMU"
    require_exec "$QEMU_IMG"
    require_file "$GOLDEN_IMAGE"
    require_file "$AAVMF_CODE"
    require_file "$AAVMF_VARS"
    require_file "$SSH_KEY"
    require_file "$SSH_KEY.pub"
    mkdir -p "$INSTANCES_DIR" "$TMP_DIR"
}

remove_paths() {
    python3 - "$@" <<'PY'
import os, sys
for p in sys.argv[1:]:
    try:
        os.unlink(p)
    except FileNotFoundError:
        pass
PY
}

# Read pid from <dir>/qemu.pid; succeeds only if it looks like a PID.
read_pid() {
    local dir="$1" pid
    [ -f "$dir/qemu.pid" ] || return 1
    pid="$(tr -d '[:space:]' < "$dir/qemu.pid" 2>/dev/null || true)"
    [[ "$pid" =~ ^[0-9]+$ ]] || return 1
    echo "$pid"
}

# True if PID exists and is not a zombie.
pid_alive() {
    local pid="$1" state
    kill -0 "$pid" 2>/dev/null || return 1
    if [ -r "/proc/$pid/stat" ]; then
        state="$(awk '{print $3}' "/proc/$pid/stat" 2>/dev/null || true)"
        [ "$state" = "Z" ] && return 1
    fi
    return 0
}

# True if our QEMU process for <name> is alive (guards against PID reuse).
is_running() {
    local name="$1" dir pid cmdline
    dir="$(instance_dir "$name")"
    pid="$(read_pid "$dir")" || return 1
    pid_alive "$pid" || return 1
    if [ -r "/proc/$pid/cmdline" ]; then
        cmdline="$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null || true)"
        [[ "$cmdline" == *qemu-system-aarch64* && "$cmdline" == *"-name $name "* ]] || return 1
    fi
    return 0
}

# True if anything on the host is LISTENing on TCP <port> (v4 or v6).
port_in_use() {
    python3 - "$1" <<'PY'
import sys
port = int(sys.argv[1])
hexport = ":%04X" % port
for path in ("/proc/net/tcp", "/proc/net/tcp6"):
    try:
        with open(path) as fh:
            next(fh, None)
            for line in fh:
                cols = line.split()
                if len(cols) >= 4 and cols[3] == "0A" and cols[1].endswith(hexport):
                    sys.exit(0)
    except OSError:
        pass
sys.exit(1)
PY
}

# Send one or more QMP commands to the instance's QMP unix socket.
qmp_cmd() {
    local sock="$1"; shift
    python3 - "$sock" "$@" <<'PY'
import json, socket, sys

sock_path, cmds = sys.argv[1], sys.argv[2:]
try:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5)
    s.connect(sock_path)
    f = s.makefile("rwb")
except OSError as exc:
    print("qmp: %s" % exc, file=sys.stderr)
    sys.exit(2)

def read_msg():
    while True:
        line = f.readline()
        if not line:
            raise EOFError("connection closed by QEMU")
        msg = json.loads(line.decode("utf-8", "replace"))
        if "event" in msg:
            continue
        return msg

rc = 0
try:
    read_msg()  # QMP greeting
    f.write(b'{"execute":"qmp_capabilities"}\n')
    f.flush()
    read_msg()
    for c in cmds:
        f.write((json.dumps({"execute": c}) + "\n").encode())
        f.flush()
        resp = read_msg()
        if "error" in resp:
            print("qmp: %s: %s" % (c, resp["error"].get("desc", resp["error"])), file=sys.stderr)
            rc = 1
except Exception as exc:  # noqa: BLE001
    print("qmp: %s" % exc, file=sys.stderr)
    rc = 1
finally:
    try:
        f.close()
    except Exception:  # noqa: BLE001
        pass
    s.close()
sys.exit(rc)
PY
}

disk_summary() {
    # -U (force-share) lets us inspect the overlay while QEMU holds the image lock.
    "$QEMU_IMG" info -U --output=json "$1" 2>/dev/null | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
    v = int(d.get("virtual-size", 0))
    a = int(d.get("actual-size", 0))
    vs = ("%dG" % (v // 1024**3)) if v % (1024**3) == 0 else ("%.1fG" % (v / 1024**3))
    print("%s virtual, %d MiB allocated" % (vs, round(a / 1024**2)))
except Exception:
    print("n/a")
'
}

# Run ssh against an instance. Extra env: SSH_CONNECT_TIMEOUT, SSH_COMMAND_TIMEOUT.
ssh_exec() {
    local name="$1"; shift
    local dir port
    dir="$(instance_dir "$name")"
    port="$(vm_port "$name")"
    local opts=(
        -i "$SSH_KEY"
        -o IdentitiesOnly=yes
        -o BatchMode=yes
        -o StrictHostKeyChecking=accept-new
        -o UserKnownHostsFile="$dir/known_hosts"
        -o ConnectTimeout="${SSH_CONNECT_TIMEOUT:-10}"
        -o LogLevel=ERROR
        -p "$port"
    )
    if [ -n "${SSH_COMMAND_TIMEOUT:-}" ]; then
        exec timeout "$SSH_COMMAND_TIMEOUT" ssh "${opts[@]}" "${SSH_USER}@127.0.0.1" "$@"
    fi
    ssh "${opts[@]}" "${SSH_USER}@127.0.0.1" "$@"
}

# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------
cmd_create() {
    local name="$1"
    validate_name "$name"
    check_pool
    [ -n "$CLOUD_LOCALDS" ] || die "cloud-localds not found in PATH (needed to build the NoCloud seed ISO)"

    local dir id port
    dir="$(instance_dir "$name")"
    id="$(vm_id "$name")"
    port="$(vm_port "$name")"

    if [ -e "$dir" ]; then
        die "instance '$name' already exists at $dir (use 'destroy $name' first)"
    fi
    mkdir -p "$dir"
    chmod 0750 "$dir"

    info "creating sparse CoW overlay: $dir/disk.qcow2 (backing: $GOLDEN_IMAGE)"
    "$QEMU_IMG" create -f qcow2 -o cluster_size=65536 -b "$GOLDEN_IMAGE" -F qcow2 "$dir/disk.qcow2" "$VM_DISK_SIZE"

    # Per-VM writable UEFI variable store (pflash unit 1)
    cp "$AAVMF_VARS" "$dir/vars.fd"
    chmod 0644 "$dir/vars.fd"

    # cloud-init NoCloud seed: user tiger, passwordless sudo, pool SSH key
    local pubkey
    pubkey="$(cat "$SSH_KEY.pub")"
    cat > "$dir/meta-data" <<EOF
instance-id: ${name}
local-hostname: ${name}
EOF
    cat > "$dir/user-data" <<EOF
#cloud-config
hostname: ${name}
manage_etc_hosts: true
preserve_hostname: false
users:
  - name: ${SSH_USER}
    gecos: ${SSH_USER}
    shell: /bin/bash
    groups: [sudo, adm, users]
    sudo: "ALL=(ALL) NOPASSWD:ALL"
    lock_passwd: true
    ssh_authorized_keys:
      - '${pubkey}'
ssh_pwauth: false
disable_root: true
package_update: false
package_upgrade: false
growpart:
  mode: auto
  devices: ['/']
resize_rootfs: true
EOF
    chmod 0644 "$dir/user-data" "$dir/meta-data"

    info "building NoCloud seed ISO: $dir/seed.iso"
    TMPDIR="$TMP_DIR" "$CLOUD_LOCALDS" "$dir/seed.iso" "$dir/user-data" "$dir/meta-data"

    cat > "$dir/instance.env" <<EOF
VM_NAME=${name}
VM_ID=${id}
SSH_PORT=${port}
SSH_USER=${SSH_USER}
CREATED_AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)
EOF

    info "created $name"
    info "  dir  : $dir"
    info "  disk : $dir/disk.qcow2 ($VM_DISK_SIZE virtual, overlay on $(basename "$GOLDEN_IMAGE"))"
    info "  seed : $dir/seed.iso"
    info "  ssh  : ${SSH_USER}@127.0.0.1 -p ${port} (key: $SSH_KEY)"
    info "next: $0 start $name"
}

cmd_start() {
    local name="$1"
    validate_name "$name"
    check_pool

    local dir port pid
    dir="$(instance_dir "$name")"
    port="$(vm_port "$name")"

    [ -d "$dir" ]            || die "instance '$name' does not exist (run: $0 create $name)"
    [ -f "$dir/disk.qcow2" ] || die "missing disk: $dir/disk.qcow2"
    [ -f "$dir/seed.iso" ]   || die "missing seed ISO: $dir/seed.iso"
    [ -f "$dir/vars.fd" ]    || cp "$AAVMF_VARS" "$dir/vars.fd"

    if is_running "$name"; then
        pid="$(read_pid "$dir")"
        info "$name is already running (pid $pid, ssh 127.0.0.1:$port)"
        return 0
    fi

    # Clean leftovers from an unclean exit
    remove_paths "$dir/qemu.pid" "$dir/qmp.sock"

    if port_in_use "$port"; then
        die "host port 127.0.0.1:$port (needed for $name) is already in use by another process"
    fi

    info "starting $name (id=$(vm_id "$name"), ssh 127.0.0.1:$port, serial $dir/serial.log)"
    "$QEMU" \
        -name "$name" \
        -M virt,gic-version=3 \
        -cpu max \
        -accel tcg,thread=multi,tb-size="$TCG_TB_SIZE" \
        -smp "$VM_CPUS" \
        -m "$VM_MEMORY" \
        -object iothread,id=iothread0 \
        -drive if=pflash,format=raw,unit=0,file="$AAVMF_CODE",readonly=on \
        -drive if=pflash,format=raw,unit=1,file="$dir/vars.fd" \
        -drive file="$dir/disk.qcow2",if=none,id=hd0,format=qcow2,cache=writeback,discard=unmap \
        -device virtio-blk-pci,drive=hd0,iothread=iothread0,bootindex=1 \
        -drive file="$dir/seed.iso",if=none,id=seed0,format=raw,readonly=on \
        -device virtio-blk-pci,drive=seed0,bootindex=2 \
        -netdev user,id=net0,hostfwd=tcp:127.0.0.1:${port}-:22 \
        -device virtio-net-pci,netdev=net0 \
        -object rng-random,filename=/dev/urandom,id=rng0 \
        -device virtio-rng-pci,rng=rng0 \
        -qmp unix:"$dir/qmp.sock",server=on,wait=off \
        -display none \
        -serial file:"$dir/serial.log" \
        -daemonize \
        -pidfile "$dir/qemu.pid"

    sleep 1
    if is_running "$name"; then
        pid="$(read_pid "$dir")"
        info "started $name (pid $pid)"
        info "serial log: $dir/serial.log"
        info "ssh: $0 ssh $name   (or: ssh -i $SSH_KEY -p $port ${SSH_USER}@127.0.0.1)"
    else
        die "$name failed to start; check $dir/serial.log"
    fi
}

cmd_run() {
    local name="$1"
    validate_name "$name"
    check_pool

    local dir port qpid="" rc=0
    dir="$(instance_dir "$name")"
    port="$(vm_port "$name")"

    [ -d "$dir" ]            || die "instance '$name' does not exist (run: $0 create $name)"
    [ -f "$dir/disk.qcow2" ] || die "missing disk: $dir/disk.qcow2"
    [ -f "$dir/seed.iso" ]   || die "missing seed ISO: $dir/seed.iso"
    [ -f "$dir/vars.fd" ]    || cp "$AAVMF_VARS" "$dir/vars.fd"

    if is_running "$name"; then
        die "$name is already running (pid $(read_pid "$dir"))"
    fi

    # Clean leftovers from an unclean exit
    remove_paths "$dir/qemu.pid" "$dir/qmp.sock"

    if port_in_use "$port"; then
        die "host port 127.0.0.1:$port (needed for $name) is already in use by another process"
    fi

    cleanup_run()   { remove_paths "$dir/qemu.pid" "$dir/qmp.sock"; }
    forward_term()  { [ -z "${qpid:-}" ] || kill -TERM "$qpid" 2>/dev/null || true; }
    trap cleanup_run EXIT
    trap forward_term TERM INT

    info "running $name (foreground, id=$(vm_id "$name"), ssh 127.0.0.1:$port, serial $dir/serial.log)"
    "$QEMU" \
        -name "$name" \
        -M virt,gic-version=3 \
        -cpu max \
        -accel tcg,thread=multi,tb-size="$TCG_TB_SIZE" \
        -smp "$VM_CPUS" \
        -m "$VM_MEMORY" \
        -object iothread,id=iothread0 \
        -drive if=pflash,format=raw,unit=0,file="$AAVMF_CODE",readonly=on \
        -drive if=pflash,format=raw,unit=1,file="$dir/vars.fd" \
        -drive file="$dir/disk.qcow2",if=none,id=hd0,format=qcow2,cache=writeback,discard=unmap \
        -device virtio-blk-pci,drive=hd0,iothread=iothread0,bootindex=1 \
        -drive file="$dir/seed.iso",if=none,id=seed0,format=raw,readonly=on \
        -device virtio-blk-pci,drive=seed0,bootindex=2 \
        -netdev user,id=net0,hostfwd=tcp:127.0.0.1:${port}-:22 \
        -device virtio-net-pci,netdev=net0 \
        -object rng-random,filename=/dev/urandom,id=rng0 \
        -device virtio-rng-pci,rng=rng0 \
        -qmp unix:"$dir/qmp.sock",server=on,wait=off \
        -display none \
        -serial file:"$dir/serial.log" \
        -pidfile "$dir/qemu.pid" &
    qpid=$!
    printf '%s\n' "$qpid" > "$dir/qemu.pid"

    set +e
    wait "$qpid"
    rc=$?
    set -e
    exit "$rc"
}

cmd_stop() {
    local name="$1"
    validate_name "$name"
    local dir pid i
    dir="$(instance_dir "$name")"
    [ -d "$dir" ] || die "instance '$name' does not exist"

    if ! is_running "$name"; then
        remove_paths "$dir/qemu.pid" "$dir/qmp.sock"
        info "$name is not running"
        return 0
    fi

    pid="$(read_pid "$dir")"
    info "stopping $name (pid $pid) via ACPI powerdown"
    qmp_cmd "$dir/qmp.sock" system_powerdown >/dev/null 2>&1 || true
    for (( i = 0; i < STOP_TIMEOUT; i++ )); do
        pid_alive "$pid" || break
        sleep 1
    done

    if pid_alive "$pid"; then
        info "guest did not power off within ${STOP_TIMEOUT}s; requesting QMP quit"
        qmp_cmd "$dir/qmp.sock" quit >/dev/null 2>&1 || true
        for (( i = 0; i < 10; i++ )); do
            pid_alive "$pid" || break
            sleep 1
        done
    fi

    if pid_alive "$pid"; then
        info "QEMU still alive; sending SIGTERM"
        kill -TERM "$pid" 2>/dev/null || true
        for (( i = 0; i < 10; i++ )); do
            pid_alive "$pid" || break
            sleep 1
        done
    fi

    if pid_alive "$pid"; then
        info "QEMU still alive; sending SIGKILL"
        kill -KILL "$pid" 2>/dev/null || true
        sleep 1
    fi

    remove_paths "$dir/qemu.pid" "$dir/qmp.sock"
    info "stopped $name"
}

cmd_destroy() {
    local name="$1"
    validate_name "$name"
    local dir
    dir="$(instance_dir "$name")"
    [ -d "$dir" ] || die "instance '$name' does not exist"

    if is_running "$name"; then
        info "$name is running; stopping it first"
        cmd_stop "$name"
    fi

    # Never use rm -rf: delete the instance tree with Python shutil.rmtree.
    python3 - "$dir" <<'PY'
import shutil, sys
shutil.rmtree(sys.argv[1])
PY
    info "destroyed $name (removed $dir)"
}

cmd_status() {
    mkdir -p "$INSTANCES_DIR"
    if [ "$#" -ge 1 ]; then
        local name="$1"
        validate_name "$name"
        local dir port state pid
        dir="$(instance_dir "$name")"
        [ -d "$dir" ] || die "instance '$name' does not exist"
        port="$(vm_port "$name")"
        if is_running "$name"; then
            state="RUNNING"
            pid="$(read_pid "$dir")"
        else
            state="STOPPED"
            pid="-"
        fi
        echo "Instance    : $name"
        echo "State       : $state"
        echo "PID         : $pid"
        echo "SSH         : ${SSH_USER}@127.0.0.1 -p ${port}  (key: $SSH_KEY)"
        echo "Instance dir: $dir"
        echo "Disk        : $dir/disk.qcow2 ($(disk_summary "$dir/disk.qcow2"))"
        echo "QMP socket  : $dir/qmp.sock"
        echo "Serial log  : $dir/serial.log"
        return 0
    fi

    printf "%-8s %-8s %-8s %-9s %s\n" "NAME" "STATE" "PID" "SSH_PORT" "DISK"
    local found=0 dir name port state pid
    shopt -s nullglob
    for dir in "$INSTANCES_DIR"/vm-*; do
        [ -d "$dir" ] || continue
        name="$(basename "$dir")"
        [[ "$name" =~ ^vm-[1-9][0-9]*$ ]] || continue
        found=1
        port="$(vm_port "$name")"
        if is_running "$name"; then
            state="RUNNING"
            pid="$(read_pid "$dir")"
        else
            state="STOPPED"
            pid="-"
        fi
        printf "%-8s %-8s %-8s %-9s %s\n" "$name" "$state" "$pid" "$port" "$(disk_summary "$dir/disk.qcow2")"
    done
    shopt -u nullglob
    [ "$found" -eq 1 ] || echo "(no instances; create one with: $0 create vm-1)"
}

cmd_ssh() {
    local name="$1"; shift
    validate_name "$name"
    [ -d "$(instance_dir "$name")" ] || die "instance '$name' does not exist"
    ssh_exec "$name" "$@"
}

cmd_wait_ssh() {
    local name="$1" timeout="${2:-180}"
    validate_name "$name"
    [[ "$timeout" =~ ^[0-9]+$ ]] || die "timeout must be an integer number of seconds"
    local dir port start
    dir="$(instance_dir "$name")"
    port="$(vm_port "$name")"
    [ -d "$dir" ] || die "instance '$name' does not exist"
    is_running "$name" || die "$name is not running (start it with: $0 start $name)"

    start=$SECONDS
    while (( SECONDS - start < timeout )); do
        if SSH_CONNECT_TIMEOUT=5 ssh_exec "$name" true 2>/dev/null; then
            info "SSH is ready on $name (127.0.0.1:$port) after $((SECONDS - start))s"
            return 0
        fi
        if ! is_running "$name"; then
            die "$name exited while waiting for SSH; see $dir/serial.log"
        fi
        sleep 2
    done
    die "timed out after ${timeout}s waiting for SSH on $name; see $dir/serial.log"
}

main() {
    local cmd="${1:-}"
    case "$cmd" in
        create)   [ $# -eq 2 ] || { usage >&2; exit 2; }; cmd_create "$2" ;;
        start)    [ $# -eq 2 ] || { usage >&2; exit 2; }; cmd_start "$2" ;;
        run)      [ $# -eq 2 ] || { usage >&2; exit 2; }; cmd_run "$2" ;;
        stop)     [ $# -eq 2 ] || { usage >&2; exit 2; }; cmd_stop "$2" ;;
        destroy)  [ $# -eq 2 ] || { usage >&2; exit 2; }; cmd_destroy "$2" ;;
        status)   shift; cmd_status "$@" ;;
        ssh)      [ $# -ge 2 ] || { usage >&2; exit 2; }; shift; cmd_ssh "$@" ;;
        wait-ssh) { [ $# -ge 2 ] && [ $# -le 3 ]; } || { usage >&2; exit 2; }; shift; cmd_wait_ssh "$@" ;;
        help|-h|--help|"") usage ;;
        *) usage >&2; exit 2 ;;
    esac
}

main "$@"
