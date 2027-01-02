#!/usr/bin/env python3
"""Zero-pip X11 + AT-SPI2 Desktop Automation & Observation Helper for Linux KVM VMs.

Provides structured UI tree (`snapshot`), foreground window, GUI app/URL launch,
clipboard get/set, UTF-8 typing, mouse click/double/right/drag/scroll, hotkeys,
journalctl crash/error logs, and process/window listing over DISPLAY=:0.
"""

import argparse
import base64
import collections
import ctypes
import hmac
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import types
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

os.environ.setdefault("DISPLAY", ":0")
MAX_FILE_BYTES = 8 * 1024 * 1024
ALLOWED_PEERS = {"127.0.0.1", "::1", "10.0.2.2", "::ffff:127.0.0.1", "::ffff:10.0.2.2"}
_ATSPI_MOD = None
_XTEST_LOCK = threading.Lock()
_XTEST_CTX = None


def _get_xtest():
    """Lazy-init native libX11 + libXtst ctypes handles (~0.4ms/click vs ~110ms xdotool fork)."""
    global _XTEST_CTX
    if _XTEST_CTX is not None:
        return _XTEST_CTX if _XTEST_CTX is not False else None
    try:
        x11 = ctypes.CDLL("libX11.so.6")
        xtst = ctypes.CDLL("libXtst.so.6")
        x11.XOpenDisplay.argtypes = [ctypes.c_char_p]
        x11.XOpenDisplay.restype = ctypes.c_void_p
        x11.XFlush.argtypes = [ctypes.c_void_p]
        x11.XSync.argtypes = [ctypes.c_void_p, ctypes.c_int]
        xtst.XTestFakeMotionEvent.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_ulong]
        xtst.XTestFakeButtonEvent.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_int, ctypes.c_ulong]
        dpy = x11.XOpenDisplay(os.environ.get("DISPLAY", ":0").encode("utf-8"))
        if not dpy:
            _XTEST_CTX = False
            return None
        _XTEST_CTX = (x11, xtst, dpy)
        return _XTEST_CTX
    except Exception:
        _XTEST_CTX = False
        return None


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
    # Single xdotool invocation replaces 4 separate forks (~3x faster):
    # getactivewindow pushes wid to xdotool stack (prints nothing); stdout is: title, pid, WINDOW=..., X=..., Y=..., WIDTH=..., HEIGHT=...
    rc, out, _ = run_out(["xdotool", "getactivewindow", "getwindowname", "getwindowpid", "getwindowgeometry", "--shell"])
    wid = 0
    title = ""
    pid = 0
    wm_class = ""
    rect = {"x": 0, "y": 0, "w": 0, "h": 0}
    if rc == 0 and out.strip():
        lines = out.splitlines()
        kv_start = 0
        for idx, line in enumerate(lines):
            if line.startswith("WINDOW="):
                kv_start = idx
                break
        head = lines[:kv_start] if kv_start > 0 else []
        if len(head) >= 2 and head[-1].strip().isdigit():
            pid = int(head[-1].strip())
            title = "\n".join(head[:-1]).strip()
        elif head:
            title = head[0].strip()
        kv = dict(l.split("=", 1) for l in lines[kv_start:] if "=" in l)
        if str(kv.get("WINDOW", "")).strip().isdigit():
            wid = int(kv["WINDOW"].strip())
        rect = {
            "x": int(kv.get("X", 0)),
            "y": int(kv.get("Y", 0)),
            "w": int(kv.get("WIDTH", 0)),
            "h": int(kv.get("HEIGHT", 0)),
        }
    if wid > 0:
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


def _load_atspi():
    global _ATSPI_MOD
    if _ATSPI_MOD is not None:
        return _ATSPI_MOD
    if not _ensure_atspi_bus():
        return None
    try:
        import gi  # type: ignore

        gi.require_version("Atspi", "2.0")
        from gi.repository import Atspi  # type: ignore
        _ATSPI_MOD = Atspi
        return Atspi
    except Exception:
        return None


def collect_atspi_elements(max_elements=80, active_pid=0):
    elements = []
    Atspi = _load_atspi()
    if Atspi is None:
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
            if w["w"] <= 0 or w["h"] <= 0 or (w["x"] + w["w"]) <= 0 or (w["y"] + w["h"]) <= 0:
                continue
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
    btn_num = int({"left": 1, "middle": 2, "right": 3}.get(str(args.button).lower(), args.button))
    cnt = max(1, int(args.count))
    ix, iy = int(round(args.x)), int(round(args.y))
    xt = _get_xtest()
    if xt is not None:
        x11, xtst, dpy = xt
        with _XTEST_LOCK:
            xtst.XTestFakeMotionEvent(dpy, -1, ix, iy, 0)
            for i in range(cnt):
                xtst.XTestFakeButtonEvent(dpy, btn_num, 1, 0)
                xtst.XTestFakeButtonEvent(dpy, btn_num, 0, 0)
                x11.XSync(dpy, 0)
                if i + 1 < cnt:
                    time.sleep(0.035)
        return {"ok": True, "x": ix, "y": iy, "button": args.button, "count": cnt, "method": "xtest"}
    cmd = ["xdotool", "mousemove", str(ix), str(iy), "click"]
    if cnt > 1:
        cmd += ["--repeat", str(cnt), "--delay", "35"]
    cmd.append(str(btn_num))
    rc, _, err = run_out(cmd)
    return {"ok": rc == 0, "x": ix, "y": iy, "button": args.button, "count": cnt, **({"error": err.strip()} if rc != 0 else {})}


def cmd_drag(args):
    steps = max(2, min(30, args.steps))
    btn_num = int({"left": 1, "middle": 2, "right": 3}.get(str(args.button).lower(), 1))
    x1, y1, x2, y2 = int(round(args.x)), int(round(args.y)), int(round(args.x2)), int(round(args.y2))
    xt = _get_xtest()
    if xt is not None:
        x11, xtst, dpy = xt
        with _XTEST_LOCK:
            xtst.XTestFakeMotionEvent(dpy, -1, x1, y1, 0)
            xtst.XTestFakeButtonEvent(dpy, btn_num, 1, 0)
            x11.XFlush(dpy)
            for i in range(1, steps + 1):
                time.sleep(0.008)
                ix = int(round(x1 + (x2 - x1) * i / steps))
                iy = int(round(y1 + (y2 - y1) * i / steps))
                xtst.XTestFakeMotionEvent(dpy, -1, ix, iy, 0)
                x11.XFlush(dpy)
            xtst.XTestFakeButtonEvent(dpy, btn_num, 0, 0)
            x11.XSync(dpy, 0)
        return {"ok": True, "x": x1, "y": y1, "x2": x2, "y2": y2, "method": "xtest"}
    # Fallback: single chained xdotool invocation
    cmd = ["xdotool", "mousemove", str(x1), str(y1), "mousedown", str(btn_num)]
    for i in range(1, steps + 1):
        ix = int(round(x1 + (x2 - x1) * i / steps))
        iy = int(round(y1 + (y2 - y1) * i / steps))
        cmd += ["sleep", "0.01", "mousemove", str(ix), str(iy)]
    cmd += ["mouseup", str(btn_num)]
    rc, _, err = run_out(cmd, timeout=8.0)
    return {"ok": rc == 0, "x": x1, "y": y1, "x2": x2, "y2": y2, **({"error": err.strip()} if rc != 0 else {})}


def cmd_scroll(args):
    btn_map = {"up": 4, "down": 5, "left": 6, "right": 7}
    btn_num = btn_map.get(args.direction.lower(), 5)
    amt = max(1, min(30, int(args.amount)))
    xt = _get_xtest()
    if xt is not None:
        x11, xtst, dpy = xt
        with _XTEST_LOCK:
            if args.x >= 0 and args.y >= 0:
                xtst.XTestFakeMotionEvent(dpy, -1, int(round(args.x)), int(round(args.y)), 0)
            for _ in range(amt):
                xtst.XTestFakeButtonEvent(dpy, btn_num, 1, 0)
                xtst.XTestFakeButtonEvent(dpy, btn_num, 0, 0)
            x11.XSync(dpy, 0)
        return {"ok": True, "direction": args.direction, "amount": amt, "method": "xtest"}
    cmd = ["xdotool"]
    if args.x >= 0 and args.y >= 0:
        cmd += ["mousemove", str(int(args.x)), str(int(args.y))]
    cmd += ["click", "--repeat", str(amt), "--delay", "5", str(btn_num)]
    rc, _, err = run_out(cmd)
    return {"ok": rc == 0, "direction": args.direction, "amount": amt, **({"error": err.strip()} if rc != 0 else {})}


def cmd_type(args):
    text = base64.b64decode(args.text_b64).decode("utf-8") if args.text_b64 else (args.text or "")
    is_simple_ascii = all(32 <= ord(ch) <= 126 for ch in text)
    if is_simple_ascii:
        rc, _, err = run_out(["xdotool", "type", "--clearmodifiers", "--delay", "1", "--", text], timeout=10.0)
        return {"ok": rc == 0, "method": "xdotool", "length": len(text), **({"error": err.strip()} if rc != 0 else {})}
    # Unicode / Chinese / multiline: paste via clipboard and restore previous clipboard content.
    prev_clip = clipboard_get_text()
    clipboard_set_text(text)
    time.sleep(0.03)
    rc, _, err = run_out(["xdotool", "key", "--clearmodifiers", "ctrl+v"], timeout=5.0)
    if prev_clip is not None:
        time.sleep(0.04)
        clipboard_set_text(prev_clip)
    return {"ok": rc == 0, "method": "xclip-paste", "length": len(text), "clipboard_restored": True, **({"error": err.strip()} if rc != 0 else {})}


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
        time.sleep(0.05)
        return {"ok": True, "launched": cmd[0], "pid": p.pid, "argv": cmd}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


_APPS_CACHE = (0.0, None)


def cmd_logs(args):
    n = max(1, min(100, args.lines))
    raw_lines = []
    rc, out, _ = run_out(["journalctl", "--user", "-n", str(n), "--no-pager", "-o", "short-iso"], timeout=5.0)
    if rc == 0:
        raw_lines.extend(out.splitlines())
    rc2, out2, _ = run_out(["journalctl", "-p", "err..emerg", "-n", str(n), "--no-pager", "-o", "short-iso"], timeout=5.0)
    if rc2 == 0:
        raw_lines.extend(out2.splitlines())
    seen = set()
    iso_re = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[^\s]*)")
    dedup = []
    for idx, raw in enumerate(raw_lines):
        line = raw.strip()
        if not line or line.startswith("-- Boot ") or line in seen:
            continue
        seen.add(line)
        m = iso_re.match(line)
        dedup.append((m.group(1) if m else "", idx, line))
    dedup.sort(key=lambda item: (item[0] == "", item[0], item[1]))
    entries = [item[2] for item in dedup][-n:]
    crash_re = re.compile(r"segfault|core dumped|SIGSEGV|SIGABRT|Out of memory|killed process|FATAL EXCEPTION|panic:", re.I)
    crashes = sum(1 for l in entries if crash_re.search(l))
    return {"ok": True, "platform": "linux", "count": len(entries), "crashes": crashes, "entries": entries}


def cmd_apps(_args):
    global _APPS_CACHE
    now = time.monotonic()
    if _APPS_CACHE[1] is not None and (now - _APPS_CACHE[0]) < 30.0:
        return _APPS_CACHE[1]
    apps = []
    seen = set()
    dirs = ["/usr/share/applications", os.path.expanduser("~/.local/share/applications")]
    for d in dirs:
        if not os.path.isdir(d):
            continue
        try:
            names = sorted(os.listdir(d))
        except Exception:
            continue
        for fn in names:
            if not fn.endswith(".desktop"):
                continue
            fp = os.path.join(d, fn)
            try:
                with open(fp, "r", encoding="utf-8", errors="replace") as fh:
                    in_entry = False
                    entry_type = ""
                    name = ""
                    exec_cmd = ""
                    hidden = False
                    for line in fh:
                        s = line.strip()
                        if not s or s.startswith("#"):
                            continue
                        if s.startswith("["):
                            in_entry = (s == "[Desktop Entry]")
                            continue
                        if not in_entry or "=" not in s:
                            continue
                        k, v = s.split("=", 1)
                        k = k.strip()
                        v = v.strip()
                        if k == "Type":
                            entry_type = v
                        elif k == "Name" and not name:
                            name = v
                        elif k == "Exec" and not exec_cmd:
                            exec_cmd = re.sub(r"\s+%[a-zA-Z]", "", v).strip()
                        elif k in ("NoDisplay", "Hidden") and v.lower() == "true":
                            hidden = True
                if hidden or entry_type != "Application" or not name:
                    continue
                key = name.lower()
                if key in seen:
                    continue
                seen.add(key)
                apps.append({
                    "name": name,
                    "desktop_id": fn[:-8],
                    "exec": exec_cmd,
                    "path": fp,
                })
            except Exception:
                continue
    apps.sort(key=lambda a: a["name"].lower())
    payload = {"ok": True, "platform": "linux", "count": len(apps), "apps": apps}
    _APPS_CACHE = (now, payload)
    return payload


def cmd_network(_args):
    rc, out, _ = run_out(["ss", "-Htan"], timeout=4.0)
    if rc != 0:
        _, out, _ = run_out(["ss", "-Htnp", "state", "established"], timeout=4.0)
    conns = [l.strip() for l in out.splitlines() if l.strip()][:40]
    return {"ok": True, "platform": "linux", "count": len(conns), "connections": conns}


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


def cmd_serve(args):
    # Pre-warm AT-SPI2 & libXtst once at server boot (~0.4ms clicks, ~50ms snapshots).
    _load_atspi()
    _get_xtest()

    agent_token = str(getattr(args, "token", "") or os.environ.get("VM_AGENT_TOKEN") or "").strip()
    if not agent_token:
        tok_file = str(os.environ.get("VM_AGENT_TOKEN_FILE") or os.path.expanduser("~/.config/vm-pool/agent-token.txt")).strip()
        try:
            if tok_file and os.path.isfile(tok_file):
                with open(tok_file, "r", encoding="utf-8") as fh:
                    agent_token = fh.read().strip()
        except Exception:
            agent_token = ""

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, _fmt, *_args):
            return

        def _send(self, code, obj):
            raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            self.wfile.write(raw)

        def _check_peer(self, path="/"):
            peer = self.client_address[0] if self.client_address else ""
            if peer not in ALLOWED_PEERS:
                self._send(403, {"ok": False, "error": "forbidden_peer", "peer": peer})
                return False
            if agent_token and path not in ("/", "/health"):
                presented = str(self.headers.get("X-Agent-Token") or "").strip()
                if not hmac.compare_digest(presented, agent_token):
                    self._send(401, {"ok": False, "error": "unauthorized"})
                    return False
            return True

        def _read_json(self):
            n = int(self.headers.get("Content-Length") or 0)
            if n <= 0:
                return {}
            if n > 12 * 1024 * 1024:
                raise ValueError("body_too_large")
            raw = self.rfile.read(n)
            return json.loads(raw.decode("utf-8")) if raw else {}

        def do_GET(self):
            u = urlparse(self.path)
            p = u.path.rstrip("/") or "/"
            if not self._check_peer(p):
                return
            qs = parse_qs(u.query)
            try:
                if p in ("/", "/health"):
                    self._send(200, {"ok": True, "platform": "linux", "pid": os.getpid(), "display": os.environ.get("DISPLAY", ":0"), "atspi_ready": _ATSPI_MOD is not None, "auth": bool(agent_token)})
                elif p == "/foreground":
                    self._send(200, get_foreground())
                elif p == "/snapshot":
                    mx = max(5, min(200, int((qs.get("max") or ["80"])[0])))
                    self._send(200, cmd_snapshot(types.SimpleNamespace(max=mx)))
                elif p == "/clipboard":
                    self._send(200, {"ok": True, "text": clipboard_get_text()})
                elif p == "/logs":
                    ln = max(1, min(100, int((qs.get("lines") or ["25"])[0])))
                    self._send(200, cmd_logs(types.SimpleNamespace(lines=ln)))
                elif p == "/apps":
                    self._send(200, cmd_apps(None))
                elif p == "/network":
                    self._send(200, cmd_network(None))
                elif p == "/processes":
                    self._send(200, cmd_processes(None))
                else:
                    self._send(404, {"ok": False, "error": "not_found", "path": p})
            except Exception as exc:
                self._send(500, {"ok": False, "error": str(exc)})

        def do_POST(self):
            u = urlparse(self.path)
            p = u.path.rstrip("/") or "/"
            if not self._check_peer(p):
                return
            try:
                body = self._read_json()
                if p == "/clipboard":
                    txt = str(body.get("text", ""))
                    ok = clipboard_set_text(txt)
                    self._send(200 if ok else 500, {"ok": ok, "length": len(txt)})
                elif p == "/launch":
                    res = cmd_launch(types.SimpleNamespace(app=str(body.get("app") or ""), url=str(body.get("url") or ""), extra_args=list(body.get("args") or [])))
                    self._send(200 if res.get("ok") else 400, res)
                elif p == "/input":
                    act = str(body.get("action") or "").strip().lower()
                    if act in ("click", "double_click", "right_click"):
                        cnt = int(body.get("count") or (2 if act == "double_click" else 1))
                        btn = "right" if act == "right_click" else str(body.get("button") or "left")
                        res = cmd_click(types.SimpleNamespace(x=float(body.get("x", 0)), y=float(body.get("y", 0)), button=btn, count=cnt))
                    elif act == "drag":
                        res = cmd_drag(types.SimpleNamespace(x=float(body.get("x", 0)), y=float(body.get("y", 0)), x2=float(body.get("x2", 0)), y2=float(body.get("y2", 0)), button=str(body.get("button") or "left"), steps=int(body.get("steps") or 10)))
                    elif act == "scroll":
                        res = cmd_scroll(types.SimpleNamespace(x=float(body.get("x", -1)), y=float(body.get("y", -1)), direction=str(body.get("direction") or "down"), amount=int(body.get("amount") or 3)))
                    elif act == "type":
                        res = cmd_type(types.SimpleNamespace(text=str(body.get("text") or ""), text_b64=str(body.get("text_b64") or "")))
                    elif act == "key":
                        res = cmd_key(types.SimpleNamespace(key=str(body.get("key") or "")))
                    elif act == "hotkey":
                        ks = body.get("keys")
                        kstr = "+".join(ks) if isinstance(ks, list) else str(ks or "")
                        res = cmd_hotkey(types.SimpleNamespace(keys=kstr))
                    else:
                        res = {"ok": False, "error": f"unsupported_input_action: {act}"}
                    self._send(200 if res.get("ok") else 400, res)
                elif p == "/file/push":
                    rp = str(body.get("remote_path") or "").strip()
                    if not rp or "\x00" in rp:
                        self._send(400, {"ok": False, "error": "missing_remote_path"})
                        return
                    raw = base64.b64decode(str(body.get("content_base64") or ""))
                    if len(raw) > MAX_FILE_BYTES:
                        self._send(413, {"ok": False, "error": "file_too_large", "bytes": len(raw)})
                        return
                    parent = os.path.dirname(rp)
                    if parent:
                        os.makedirs(parent, exist_ok=True)
                    with open(rp, "wb") as fh:
                        fh.write(raw)
                    self._send(200, {"ok": True, "remote_path": rp, "bytes": len(raw)})
                elif p == "/file/pull":
                    rp = str(body.get("remote_path") or "").strip()
                    if not rp or not os.path.isfile(rp):
                        self._send(404, {"ok": False, "error": "file_not_found", "remote_path": rp})
                        return
                    sz = os.path.getsize(rp)
                    if sz > MAX_FILE_BYTES:
                        self._send(413, {"ok": False, "error": "file_too_large", "bytes": sz})
                        return
                    with open(rp, "rb") as fh:
                        raw = fh.read()
                    self._send(200, {"ok": True, "remote_path": rp, "bytes": len(raw), "content_base64": base64.b64encode(raw).decode("ascii")})
                elif p == "/exec":
                    cmd = str(body.get("command") or "")
                    if not cmd:
                        self._send(400, {"ok": False, "error": "missing_command"})
                        return
                    t_sec = max(1.0, min(60.0, float(body.get("timeout_ms") or 15000) / 1000.0))
                    rc, out, err = run_out(["bash", "-lc", cmd], timeout=t_sec)
                    self._send(200, {"ok": rc == 0, "exitCode": rc, "stdout": out, "stderr": err})
                else:
                    self._send(404, {"ok": False, "error": "not_found", "path": p})
            except Exception as exc:
                self._send(500, {"ok": False, "error": str(exc)})

    class ReuseServer(ThreadingHTTPServer):
        allow_reuse_address = True

    srv = ReuseServer((args.host, int(args.port)), Handler)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return {"ok": True}


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("serve")
    p.add_argument("--host", default="0.0.0.0")
    p.add_argument("--port", type=int, default=17711)
    p.add_argument("--token", default="")
    p.set_defaults(fn=cmd_serve)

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

    p = sub.add_parser("apps")
    p.set_defaults(fn=cmd_apps)

    p = sub.add_parser("network")
    p.set_defaults(fn=cmd_network)

    p = sub.add_parser("processes")
    p.set_defaults(fn=cmd_processes)

    args = ap.parse_args()
    out = args.fn(args)
    print(json.dumps(out, ensure_ascii=False))
    if not out.get("ok", True):
        sys.exit(1)


if __name__ == "__main__":
    main()
