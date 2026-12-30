#!/usr/bin/env python3
"""Zero-dependency QEMU QMP controller for hardware-level input, framebuffer capture, and ACPI power."""
import json
import socket
import sys


def qmp_call(sock_path: str, commands: list[dict]) -> list[dict]:
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(10.0)
    sock.connect(sock_path)
    f = sock.makefile("rwb", buffering=0)
    _banner = f.readline()
    f.write(b'{"execute":"qmp_capabilities"}\n')
    _caps = f.readline()
    results = []
    for cmd in commands:
        f.write((json.dumps(cmd) + "\n").encode("utf-8"))
        while True:
            line = f.readline()
            if not line:
                break
            msg = json.loads(line.decode("utf-8"))
            if "event" in msg:
                continue
            results.append(msg)
            break
    sock.close()
    return results


def main() -> int:
    if len(sys.argv) < 3:
        print("Usage: qmp-ctl.py <qmp.sock> <status|kvm|screenshot <out.ppm>|key <qcode>|mouse <x> <y> [click]|powerdown|quit>", file=sys.stderr)
        return 2
    sock_path, action = sys.argv[1], sys.argv[2]
    if action == "status":
        res = qmp_call(sock_path, [{"execute": "query-status"}])
    elif action == "kvm":
        res = qmp_call(sock_path, [{"execute": "query-kvm"}])
    elif action == "screenshot":
        out = sys.argv[3]
        res = qmp_call(sock_path, [{"execute": "screendump", "arguments": {"filename": out}}])
    elif action == "key":
        qcode = sys.argv[3]
        res = qmp_call(sock_path, [{"execute": "send-key", "arguments": {"keys": [{"type": "qcode", "data": qcode}]}}])
    elif action == "mouse":
        # Absolute tablet coordinates in QEMU are 0..32767 for both axes.
        x, y = int(sys.argv[3]), int(sys.argv[4])
        click = len(sys.argv) > 5 and sys.argv[5] == "click"
        events = [
            {"type": "abs", "data": {"axis": "x", "value": max(0, min(32767, x))}},
            {"type": "abs", "data": {"axis": "y", "value": max(0, min(32767, y))}},
        ]
        cmds = [{"execute": "input-send-event", "arguments": {"events": events}}]
        if click:
            cmds.append({"execute": "input-send-event", "arguments": {"events": [{"type": "btn", "data": {"down": True, "button": "left"}}]}})
            cmds.append({"execute": "input-send-event", "arguments": {"events": [{"type": "btn", "data": {"down": False, "button": "left"}}]}})
        res = qmp_call(sock_path, cmds)
    elif action == "powerdown":
        res = qmp_call(sock_path, [{"execute": "system_powerdown"}])
    elif action == "quit":
        res = qmp_call(sock_path, [{"execute": "quit"}])
    else:
        print(f"Unknown action: {action}", file=sys.stderr)
        return 2
    print(json.dumps(res, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
