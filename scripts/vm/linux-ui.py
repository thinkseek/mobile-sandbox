#!/usr/bin/env python3
"""Zero-pip X11 + AT-SPI2 Desktop Automation & Observation Helper for Linux KVM VMs.

Provides structured UI tree (`snapshot`), foreground window, GUI app/URL launch,
clipboard get/set, UTF-8 typing, mouse click/double/right/drag/scroll, hotkeys,
journalctl crash/error logs, and process/window listing over DISPLAY=:0.
"""

import argparse
import base64
import collections
import json
import os
import re
import shutil
import subprocess
import sys
import time

os.environ.setdefault("DISPLAY", ":0")


def _discover_session_dbus():
    if os.environ.get("DBUS_SESSION_BUS_ADDRESS"):
        return
    uid = os.getuid()
    # 1. Prefer the live X11 desktop session's D-Bus (LightDM/XFCE often uses /tmp/dbus-*)
    for target in ("xfce4-session", "xfdesktop", "xfce4-panel", "gnome-session", "dbus-daemon"):
        try:
            p = subprocess.run(["pgrep", "-u", str(uid), "-n", target], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=1.5)
            pid = p.stdout.decode("ascii", errors="ignore").strip()
            if pid.isdigit():
                raw = open(f"/proc/{pid}/environ", "rb").read()
                for item in raw.split(b"\x00"):
                    if item.startswith(b"DBUS_SESSION_BUS_ADDRESS="):
                        val = item.split(b"=", 1)[1].decode("utf-8", errors="ignore").strip()
                        if val:
                            os.environ["DBUS_SESSION_BUS_ADDRESS"] = val
                            return
        except Exception:
            continue
    bus_path = f"/run/user/{uid}/bus"
    if os.path.exists(bus_path):
        os.environ["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={bus_path}"


_discover_session_dbus()

KEY_MAP = {
    "enter": "Return",
    "return": "Return",
    "ret": "Return",
    "esc": "Escape",
    "escape": "Escape",
    "backspace": "BackSpace",
    "bksp": "BackSpace",
    "tab": "Tab",
    "space": "space",
    "spc": "space",
    "delete": "Delete",
    "del": "Delete",
    "insert": "Insert",
    "home": "Home",
    "end": "End",
    "pageup": "Page_Up",
    "pgup": "Page_Up",
    "pagedown": "Page_Down",
    "pgdn": "Page_Down",
    "up": "Up",
    "down": "Down",
    "left": "Left",
    "right": "Right",
    "ctrl": "ctrl",
    "control": "ctrl",
    "alt": "alt",
    "shift": "shift",
    "super": "Super_L",
    "win": "Super_L",
    "meta": "Super_L",
    "cmd": "Super_L",
}
for i in range(1, 13):
    KEY_MAP[f"f{i}"] = f"F{i}"


def run_out(cmd, timeout=5.0, input_bytes=None):
    try:
        p = subprocess.run(
            cmd,
            input=input_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
        )
        return p.returncode, p.stdout.decode("utf-8", errors="replace"), p.stderr.decode("utf-8", errors="replace")
    except Exception as exc:
        return -1, "", str(exc)


def map_key(k):
    s = str(k or "").strip()
    return KEY_MAP.get(s.lower(), s)


def get_windows():
    rc, out, _ = run_out(["wmctrl", "-lpG"])
    wins = []
    if rc != 0:
        return wins
    for line in out.splitlines():
        parts = line.split(None, 8)
        if len(parts) < 8:
            continue
        wid_hex = parts[0]
        try:
            wid = int(wid_hex, 16)
            pid = int(parts[2])
            x, y, w, h = int(parts[3]), int(parts[4]), int(parts[5]), int(parts[6])
        except ValueError:
            continue
        title = parts[8].strip() if len(parts) >= 9 else ""
        wins.append({"wid": wid, "wid_hex": wid_hex, "pid": pid, "x": x, "y": y, "w": w, "h": h, "title": title})
    return wins


def get_foreground():
    rc, wid_s, _ = run_out(["xdotool", "getactivewindow"])
    wid = 0
    if rc == 0 and wid_s.strip().isdigit():
        wid = int(wid_s.strip())
    title = ""
    pid = 0
    wm_class = ""
    rect = {"x": 0, "y": 0, "w": 0, "h": 0}
    if wid > 0:
        _, t_out, _ = run_out(["xdotool", "getwindowname", str(wid)])
        title = t_out.strip()
        _, p_out, _ = run_out(["xdotool", "getwindowpid", str(wid)])
        if p_out.strip().isdigit():
            pid = int(p_out.strip())
        _, g_out, _ = run_out(["xdotool", "getwindowgeometry", "--shell", str(wid)])
        kv = dict(line.split("=", 1) for line in g_out.splitlines() if "=" in line)
        rect = {
            "x": int(kv.get("X", 0)),
            "y": int(kv.get("Y", 0)),
            "w": int(kv.get("WIDTH", 0)),
            "h": int(kv.get("HEIGHT", 0)),
        }
        _, xp_out, _ = run_out(["xprop", "-id", str(wid), "WM_CLASS"])
        m = re.findall(r'"([^"]+)"', xp_out)
        if m:
            wm_class = m[-1]
    return {"ok": True, "wid": wid, "pid": pid, "title": title, "wm_class": wm_class, "rect": rect}


def _ensure_atspi_bus():
    if os.environ.get("AT_SPI_BUS_ADDRESS"):
        return True
    # Check if org.a11y.Bus is reachable on the discovered session bus (avoids libatspi fatal dbind-ERROR abort)
    rc, out, _ = run_out([
        "dbus-send", "--session", "--dest=org.a11y.Bus", "--print-reply",
        "/org/a11y/bus", "org.a11y.Bus.GetAddress",
    ], timeout=2.0)
    if rc == 0:
        m = re.search(r'string\s+"([^"]+)"', out)
        if m:
            os.environ["AT_SPI_BUS_ADDRESS"] = m.group(1)
            return True
    # Fallback: check X11 root property AT_SPI_BUS
    rc2, out2, _ = run_out(["xprop", "-root", "AT_SPI_BUS"], timeout=2.0)
    if rc2 == 0:
        m2 = re.search(r'=\s*"([^"]+)"', out2)
        if m2:
            os.environ["AT_SPI_BUS_ADDRESS"] = m2.group(1)
            return True
    return False


def collect_atspi_elements(max_elements=80, active_pid=0):
    elements = []
    if not _ensure_atspi_bus():
        return elements
    try:
        import gi  # type: ignore

        gi.require_version("Atspi", "2.0")
        from gi.repository import Atspi  # type: ignore
    except Exception:
        return elements

    try:
        desktop = Atspi.get_desktop(0)
    except Exception:
        return elements
    if desktop is None:
        return elements

    apps = []
    n_apps = desktop.get_child_count()
    for i in range(min(n_apps, 40)):
        try:
            app = desktop.get_child_at_index(i)
            if app is None:
                continue
            app_pid = 0
            try:
                app_pid = int(app.get_process_id())
            except Exception:
                pass
            prio = 0 if (active_pid and app_pid == active_pid) else 1
            apps.append((prio, i, app, str(app.get_name() or "")))
        except Exception:
            continue
    apps.sort(key=lambda t: (t[0], t[1]))

    q = collections.deque()
    for _, _, app, app_name in apps:
        q.append((app, app_name, 0))

    deadline = time.monotonic() + 1.5
    visited = 0
    max_visited = max(300, max_elements * 6)
    interesting_roles = {
        "push button", "toggle button", "menu item", "check menu item", "radio menu item",
        "text", "entry", "password text", "label", "link", "page tab", "list item",
        "table cell", "tree item", "check box", "radio button", "combo box", "frame",
        "dialog", "menu bar", "tool bar", "panel", "icon",
    }

    while q and len(elements) < max_elements and visited < max_visited and time.monotonic() < deadline:
        node, app_name, depth = q.popleft()
        visited += 1
        try:
            role = str(node.get_role_name() or "")
            name = str(node.get_name() or "").strip()[:96]
            comp = node.get_component_iface()
            x = y = w = h = 0
            if comp is not None:
                ext = comp.get_extents(Atspi.CoordType.SCREEN)
                x, y, w, h = int(ext.x), int(ext.y), int(ext.width), int(ext.height)
            states = []
            try:
                ss = node.get_state_set()
                if ss.contains(Atspi.StateType.FOCUSED):
                    states.append("focused")
                if ss.contains(Atspi.StateType.SENSITIVE):
                    states.append("enabled")
                if ss.contains(Atspi.StateType.SHOWING):
                    states.append("showing")
            except Exception:
                pass
            showing = ("showing" in states) or (w > 0 and h > 0)
            if depth > 0 and showing and w > 0 and h > 0 and x >= -10 and y >= -10:
                if name or role in ("push button", "text", "entry", "menu item", "link", "page tab"):
                    if role in interesting_roles or name:
                        elements.append({
                            "ref": f"@e{len(elements) + 1}",
                            "role": role,
                            "name": name,
                            "app": app_name,
                            "focused": "focused" in states,
                            "x": x, "y": y, "w": w, "h": h,
                            "cx": x + w // 2, "cy": y + h // 2,
                        })
            if depth < 10:
                cc = node.get_child_count()
                for ci in range(min(cc, 40)):
                    if len(q) >= max_visited:
                        break
                    ch = node.get_child_at_index(ci)
                    if ch is not None:
                        q.append((ch, app_name, depth + 1))
        except Exception:
            continue
    return elements


def cmd_snapshot(args):
    t0 = time.monotonic()
    fg = get_foreground()
    windows = get_windows()
    elements = collect_atspi_elements(max_elements=args.max, active_pid=fg.get("pid", 0))
    if not elements and windows:
        for w in windows[: args.max]:
            elements.append({
                "ref": f"@e{len(elements) + 1}",
                "role": "window",
                "name": w["title"],
                "app": "",
                "focused": w["wid"] == fg.get("wid"),
                "x": w["x"], "y": w["y"], "w": w["w"], "h": w["h"],
                "cx": w["x"] + w["w"] // 2, "cy": w["y"] + w["h"] // 2,
            })
    lines = [
        f'{e["ref"]} [{e["role"]}] "{e["name"]}" ({e["cx"]},{e["cy"]})'
        for e in elements
    ]
    return {
        "ok": True,
        "platform": "linux",
        "foreground": fg,
        "windows": windows,
        "count": len(elements),
        "elements": elements,
        "snapshot": "\n".join(lines),
        "ms": int((time.monotonic() - t0) * 1000),
    }


def clipboard_set_text(text):
    data = text.encode("utf-8")
    # xclip forks a background selection owner; close stdout/stderr so SSH never blocks waiting for EOF.
    p = subprocess.Popen(
        ["xclip", "-i", "-selection", "clipboard"],
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        close_fds=True,
        start_new_session=True,
    )
    assert p.stdin is not None
    p.stdin.write(data)
    p.stdin.close()
    p.wait(timeout=3)
    return p.returncode == 0


def clipboard_get_text():
    rc, out, _ = run_out(["xclip", "-o", "-selection", "clipboard"], timeout=3.0)
    return out if rc == 0 else ""


def cmd_click(args):
    btn = {"left": "1", "middle": "2", "right": "3"}.get(args.button, str(args.button))
    rc, _, err = run_out([
        "xdotool", "mousemove", str(int(args.x)), str(int(args.y)),
        "click", "--repeat", str(max(1, args.count)), "--delay", "40", btn,
    ])
    return {"ok": rc == 0, "x": int(args.x), "y": int(args.y), "button": args.button, "count": args.count, **({"error": err.strip()} if rc != 0 else {})}


def cmd_drag(args):
    steps = max(2, min(30, args.steps))
    btn = {"left": "1", "middle": "2", "right": "3"}.get(args.button, "1")
    run_out(["xdotool", "mousemove", str(int(args.x)), str(int(args.y)), "mousedown", btn])
    for i in range(1, steps + 1):
        ix = int(round(args.x + (args.x2 - args.x) * i / steps))
        iy = int(round(args.y + (args.y2 - args.y) * i / steps))
        run_out(["xdotool", "mousemove", str(ix), str(iy)])
        time.sleep(0.012)
    rc, _, err = run_out(["xdotool", "mouseup", btn])
    return {"ok": rc == 0, "x": int(args.x), "y": int(args.y), "x2": int(args.x2), "y2": int(args.y2), **({"error": err.strip()} if rc != 0 else {})}


def cmd_scroll(args):
    btn_map = {"up": "4", "down": "5", "left": "6", "right": "7"}
    btn = btn_map.get(args.direction.lower(), "5")
    cmd = ["xdotool"]
    if args.x >= 0 and args.y >= 0:
        cmd += ["mousemove", str(int(args.x)), str(int(args.y))]
    cmd += ["click", "--repeat", str(max(1, min(30, args.amount))), "--delay", "20", btn]
    rc, _, err = run_out(cmd)
    return {"ok": rc == 0, "direction": args.direction, "amount": args.amount, **({"error": err.strip()} if rc != 0 else {})}


def cmd_type(args):
    text = base64.b64decode(args.text_b64).decode("utf-8") if args.text_b64 else (args.text or "")
    is_simple_ascii = all(32 <= ord(ch) <= 126 for ch in text)
    if is_simple_ascii:
        rc, _, err = run_out(["xdotool", "type", "--clearmodifiers", "--delay", "5", "--", text], timeout=10.0)
        return {"ok": rc == 0, "method": "xdotool", "length": len(text), **({"error": err.strip()} if rc != 0 else {})}
    # Unicode / Chinese / multiline: paste via clipboard for 100% reliability on X11.
    clipboard_set_text(text)
    time.sleep(0.05)
    rc, _, err = run_out(["xdotool", "key", "--clearmodifiers", "ctrl+v"], timeout=5.0)
    return {"ok": rc == 0, "method": "xclip-paste", "length": len(text), **({"error": err.strip()} if rc != 0 else {})}


def cmd_key(args):
    mapped = map_key(args.key)
    rc, _, err = run_out(["xdotool", "key", "--clearmodifiers", mapped])
    return {"ok": rc == 0, "key": args.key, "xkey": mapped, **({"error": err.strip()} if rc != 0 else {})}


def cmd_hotkey(args):
    parts = [map_key(p) for p in re.split(r"[+\s]+", args.keys.strip()) if p]
    combo = "+".join(parts)
    rc, _, err = run_out(["xdotool", "key", "--clearmodifiers", combo])
    return {"ok": rc == 0, "keys": parts, "combo": combo, **({"error": err.strip()} if rc != 0 else {})}


def cmd_launch(args):
    if args.url:
        browser = shutil.which("chromium") or shutil.which("google-chrome") or shutil.which("firefox") or shutil.which("xdg-open")
        if not browser:
            return {"ok": False, "error": "no_browser_installed"}
        cmd = [browser, "--no-first-run", "--no-default-browser-check", args.url] if "chrom" in os.path.basename(browser) else [browser, args.url]
    elif args.app:
        cmd = [args.app] + (args.extra_args or [])
    else:
        return {"ok": False, "error": "missing_app_or_url"}
    try:
        p = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            start_new_session=True,
        )
        time.sleep(0.25)
        return {"ok": True, "launched": cmd[0], "pid": p.pid, "argv": cmd}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def cmd_logs(args):
    n = max(1, min(100, args.lines))
    rc, out, _ = run_out(["journalctl", "--user", "-n", str(n), "--no-pager", "-o", "short-iso"], timeout=5.0)
    lines = [l for l in out.splitlines() if l.strip()] if rc == 0 else []
    rc2, out2, _ = run_out(["journalctl", "-p", "err..emerg", "-n", str(n), "--no-pager", "-o", "short-iso"], timeout=5.0)
    if rc2 == 0:
        lines.extend([l for l in out2.splitlines() if l.strip()])
    crash_re = re.compile(r"segfault|core dumped|SIGSEGV|SIGABRT|Out of memory|killed process", re.I)
    crashes = sum(1 for l in lines if crash_re.search(l))
    return {"ok": True, "count": len(lines), "crashes": crashes, "entries": lines[-n:]}


def cmd_processes(_args):
    windows = get_windows()
    _, out, _ = run_out(["ps", "-eo", "pid=,pcpu=,rss=,comm=", "--sort=-rss"], timeout=4.0)
    top = []
    for line in out.splitlines()[:25]:
        parts = line.split(None, 3)
        if len(parts) == 4:
            top.append({
                "pid": int(parts[0]),
                "cpu_pct": float(parts[1]),
                "mem_mb": round(int(parts[2]) / 1024),
                "name": parts[3].strip(),
            })
    return {"ok": True, "window_count": len(windows), "windows": windows, "top": top}


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("snapshot")
    p.add_argument("--max", type=int, default=80)
    p.set_defaults(fn=cmd_snapshot)

    p = sub.add_parser("foreground")
    p.set_defaults(fn=lambda _a: get_foreground())

    p = sub.add_parser("click")
    p.add_argument("--x", type=float, required=True)
    p.add_argument("--y", type=float, required=True)
    p.add_argument("--button", default="left")
    p.add_argument("--count", type=int, default=1)
    p.set_defaults(fn=cmd_click)

    p = sub.add_parser("drag")
    p.add_argument("--x", type=float, required=True)
    p.add_argument("--y", type=float, required=True)
    p.add_argument("--x2", type=float, required=True)
    p.add_argument("--y2", type=float, required=True)
    p.add_argument("--button", default="left")
    p.add_argument("--steps", type=int, default=10)
    p.set_defaults(fn=cmd_drag)

    p = sub.add_parser("scroll")
    p.add_argument("--x", type=float, default=-1)
    p.add_argument("--y", type=float, default=-1)
    p.add_argument("--direction", default="down")
    p.add_argument("--amount", type=int, default=3)
    p.set_defaults(fn=cmd_scroll)

    p = sub.add_parser("type")
    p.add_argument("--text", default="")
    p.add_argument("--text-b64", default="")
    p.set_defaults(fn=cmd_type)

    p = sub.add_parser("key")
    p.add_argument("--key", required=True)
    p.set_defaults(fn=cmd_key)

    p = sub.add_parser("hotkey")
    p.add_argument("--keys", required=True)
    p.set_defaults(fn=cmd_hotkey)

    p = sub.add_parser("clipboard-get")
    p.set_defaults(fn=lambda _a: {"ok": True, "text": clipboard_get_text()})

    p = sub.add_parser("clipboard-set")
    p.add_argument("--text", default="")
    p.add_argument("--text-b64", default="")
    def _clip_set(a):
        txt = base64.b64decode(a.text_b64).decode("utf-8") if a.text_b64 else (a.text or "")
        ok = clipboard_set_text(txt)
        return {"ok": ok, "length": len(txt)}
    p.set_defaults(fn=_clip_set)

    p = sub.add_parser("launch")
    p.add_argument("--app", default="")
    p.add_argument("--url", default="")
    p.add_argument("extra_args", nargs="*")
    p.set_defaults(fn=cmd_launch)

    p = sub.add_parser("logs")
    p.add_argument("--lines", type=int, default=25)
    p.set_defaults(fn=cmd_logs)

    p = sub.add_parser("processes")
    p.set_defaults(fn=cmd_processes)

    args = ap.parse_args()
    out = args.fn(args)
    print(json.dumps(out, ensure_ascii=False))
    if not out.get("ok", True):
        sys.exit(1)


if __name__ == "__main__":
    main()
