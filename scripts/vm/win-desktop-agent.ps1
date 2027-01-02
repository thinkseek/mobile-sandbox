<#
.SYNOPSIS
  Console Session-1 Desktop Automation & UIAutomation Agent for Windows 10/11 VMs.
  Runs in the interactive user session (Session 1) on http://127.0.0.1:17777/ so
  SSH / host agents can inspect real UIAutomation trees, launch visible GUI apps,
  access the real desktop clipboard, inject Unicode/Chinese SendInput keyboard &
  mouse/scroll/hotkey events, and read foreground window, processes, and crash logs.
#>
param(
    [int]$Port = 17777,
    [string]$Token = $env:VM_AGENT_TOKEN
)

$ErrorActionPreference = "Continue"
if (-not $Token) {
    $tokFile = if ($env:VM_AGENT_TOKEN_FILE) { $env:VM_AGENT_TOKEN_FILE } else { "C:\ProgramData\vm-pool\agent-token.txt" }
    if (Test-Path -LiteralPath $tokFile) {
        try { $Token = (Get-Content -LiteralPath $tokFile -Raw -ErrorAction Stop).Trim() } catch { $Token = "" }
    }
}

Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
Add-Type -AssemblyName System.Windows.Forms

Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using System.Text;

public static class VmDesktopWin32 {
    [StructLayout(LayoutKind.Sequential)]
    public struct RECT { public int Left; public int Top; public int Right; public int Bottom; }

    [StructLayout(LayoutKind.Sequential)]
    public struct INPUT {
        public uint type;
        public InputUnion u;
    }

    [StructLayout(LayoutKind.Explicit)]
    public struct InputUnion {
        [FieldOffset(0)] public MOUSEINPUT mi;
        [FieldOffset(0)] public KEYBDINPUT ki;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct MOUSEINPUT {
        public int dx;
        public int dy;
        public uint mouseData;
        public uint dwFlags;
        public uint time;
        public IntPtr dwExtraInfo;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct KEYBDINPUT {
        public ushort wVk;
        public ushort wScan;
        public uint dwFlags;
        public uint time;
        public IntPtr dwExtraInfo;
    }

    public const uint INPUT_MOUSE = 0;
    public const uint INPUT_KEYBOARD = 1;
    public const uint MOUSEEVENTF_MOVE = 0x0001;
    public const uint MOUSEEVENTF_LEFTDOWN = 0x0002;
    public const uint MOUSEEVENTF_LEFTUP = 0x0004;
    public const uint MOUSEEVENTF_RIGHTDOWN = 0x0008;
    public const uint MOUSEEVENTF_RIGHTUP = 0x0010;
    public const uint MOUSEEVENTF_MIDDLEDOWN = 0x0020;
    public const uint MOUSEEVENTF_MIDDLEUP = 0x0040;
    public const uint MOUSEEVENTF_WHEEL = 0x0800;
    public const uint MOUSEEVENTF_HWHEEL = 0x01000;
    public const uint MOUSEEVENTF_ABSOLUTE = 0x8000;
    public const uint KEYEVENTF_EXTENDEDKEY = 0x0001;
    public const uint KEYEVENTF_KEYUP = 0x0002;
    public const uint KEYEVENTF_UNICODE = 0x0004;

    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern IntPtr GetShellWindow();
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetWindowText(IntPtr hWnd, StringBuilder lpString, int nMaxCount);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT lpRect);
    [DllImport("user32.dll")] public static extern int GetSystemMetrics(int nIndex);
    [DllImport("user32.dll", SetLastError = true)] public static extern uint SendInput(uint nInputs, INPUT[] pInputs, int cbSize);
    [DllImport("kernel32.dll")] public static extern IntPtr GetConsoleWindow();
    [DllImport("kernel32.dll")] public static extern bool FreeConsole();
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
    [DllImport("user32.dll")] public static extern bool SetProcessDpiAwarenessContext(IntPtr dpiContext);
    [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();

    public static void EnableDpiAwareness() {
        try {
            if (!SetProcessDpiAwarenessContext((IntPtr)(-4))) SetProcessDPIAware();
        } catch {
            try { SetProcessDPIAware(); } catch {}
        }
    }

    public static void HideOwnConsole() {
        EnableDpiAwareness();
        IntPtr h = GetConsoleWindow();
        if (h != IntPtr.Zero) ShowWindow(h, 0);
        FreeConsole();
    }

    public static int ScreenWidth() { int w = GetSystemMetrics(0); return w > 0 ? w : 1920; }
    public static int ScreenHeight() { int h = GetSystemMetrics(1); return h > 0 ? h : 1080; }

    public static string GetTitle(IntPtr hwnd) {
        if (hwnd == IntPtr.Zero) return "";
        StringBuilder sb = new StringBuilder(512);
        GetWindowText(hwnd, sb, sb.Capacity);
        return sb.ToString();
    }

    private static int NormX(int x) {
        int w = Math.Max(1, ScreenWidth() - 1);
        int clamped = Math.Max(0, Math.Min(w, x));
        return (int)Math.Round(clamped * 65535.0 / w);
    }

    private static int NormY(int y) {
        int h = Math.Max(1, ScreenHeight() - 1);
        int clamped = Math.Max(0, Math.Min(h, y));
        return (int)Math.Round(clamped * 65535.0 / h);
    }

    public static void MouseMove(int x, int y) {
        INPUT[] inp = new INPUT[1];
        inp[0].type = INPUT_MOUSE;
        inp[0].u.mi.dx = NormX(x);
        inp[0].u.mi.dy = NormY(y);
        inp[0].u.mi.dwFlags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE;
        SendInput(1, inp, Marshal.SizeOf(typeof(INPUT)));
    }

    public static void MouseButton(int x, int y, string button, bool down, bool up) {
        MouseMove(x, y);
        uint df = MOUSEEVENTF_LEFTDOWN, uf = MOUSEEVENTF_LEFTUP;
        if (button == "right") { df = MOUSEEVENTF_RIGHTDOWN; uf = MOUSEEVENTF_RIGHTUP; }
        else if (button == "middle") { df = MOUSEEVENTF_MIDDLEDOWN; uf = MOUSEEVENTF_MIDDLEUP; }
        int cnt = (down ? 1 : 0) + (up ? 1 : 0);
        if (cnt == 0) return;
        INPUT[] inp = new INPUT[cnt];
        int i = 0;
        if (down) {
            inp[i].type = INPUT_MOUSE;
            inp[i].u.mi.dx = NormX(x); inp[i].u.mi.dy = NormY(y);
            inp[i].u.mi.dwFlags = df | MOUSEEVENTF_ABSOLUTE;
            i++;
        }
        if (up) {
            inp[i].type = INPUT_MOUSE;
            inp[i].u.mi.dx = NormX(x); inp[i].u.mi.dy = NormY(y);
            inp[i].u.mi.dwFlags = uf | MOUSEEVENTF_ABSOLUTE;
        }
        SendInput((uint)cnt, inp, Marshal.SizeOf(typeof(INPUT)));
    }

    public static void MouseWheel(int x, int y, int delta, bool horizontal) {
        if (x >= 0 && y >= 0) MouseMove(x, y);
        INPUT[] inp = new INPUT[1];
        inp[0].type = INPUT_MOUSE;
        inp[0].u.mi.mouseData = unchecked((uint)delta);
        inp[0].u.mi.dwFlags = horizontal ? MOUSEEVENTF_HWHEEL : MOUSEEVENTF_WHEEL;
        SendInput(1, inp, Marshal.SizeOf(typeof(INPUT)));
    }

    public static void KeyVk(ushort vk, bool keyUp) {
        INPUT[] inp = new INPUT[1];
        inp[0].type = INPUT_KEYBOARD;
        inp[0].u.ki.wVk = vk;
        inp[0].u.ki.dwFlags = keyUp ? KEYEVENTF_KEYUP : 0;
        SendInput(1, inp, Marshal.SizeOf(typeof(INPUT)));
    }

    public static void TypeUnicode(string text) {
        if (string.IsNullOrEmpty(text)) return;
        foreach (char ch in text) {
            if (ch == '\r') continue;
            if (ch == '\n') { KeyVk(0x0D, false); KeyVk(0x0D, true); continue; }
            if (ch == '\t') { KeyVk(0x09, false); KeyVk(0x09, true); continue; }
            INPUT[] inp = new INPUT[2];
            inp[0].type = INPUT_KEYBOARD;
            inp[0].u.ki.wScan = (ushort)ch;
            inp[0].u.ki.dwFlags = KEYEVENTF_UNICODE;
            inp[1].type = INPUT_KEYBOARD;
            inp[1].u.ki.wScan = (ushort)ch;
            inp[1].u.ki.dwFlags = KEYEVENTF_UNICODE | KEYEVENTF_KEYUP;
            SendInput(2, inp, Marshal.SizeOf(typeof(INPUT)));
        }
    }
}
"@

[VmDesktopWin32]::HideOwnConsole()

$VkMap = @{
    "enter"=0x0D; "return"=0x0D; "ret"=0x0D; "tab"=0x09; "esc"=0x1B; "escape"=0x1B
    "backspace"=0x08; "bksp"=0x08; "space"=0x20; "spc"=0x20; "delete"=0x2E; "del"=0x2E
    "insert"=0x2D; "home"=0x24; "end"=0x23; "pageup"=0x21; "pgup"=0x21; "pagedown"=0x22; "pgdn"=0x22
    "left"=0x25; "up"=0x26; "right"=0x27; "down"=0x28
    "ctrl"=0x11; "control"=0x11; "lctrl"=0xA2; "rctrl"=0xA3
    "alt"=0x12; "menu"=0x12; "lalt"=0xA4; "ralt"=0xA5
    "shift"=0x10; "lshift"=0xA0; "rshift"=0xA1
    "win"=0x5B; "super"=0x5B; "meta"=0x5B; "cmd"=0x5B; "lwin"=0x5B
    "f1"=0x70; "f2"=0x71; "f3"=0x72; "f4"=0x73; "f5"=0x74; "f6"=0x75
    "f7"=0x76; "f8"=0x77; "f9"=0x78; "f10"=0x79; "f11"=0x7A; "f12"=0x7B
    "minus"=0xBD; "equal"=0xBB; "slash"=0xBF; "dot"=0xBE; "comma"=0xBC; "semicolon"=0xBA
}
for ($c = [int][char]'a'; $c -le [int][char]'z'; $c++) {
    $VkMap[[string][char]$c] = [int][char]([string][char]$c).ToUpper()
}
for ($d = [int][char]'0'; $d -le [int][char]'9'; $d++) {
    $VkMap[[string][char]$d] = $d
}

function Resolve-Vk([string]$name) {
    $k = $name.Trim().ToLowerInvariant()
    if ($VkMap.ContainsKey($k)) { return [uint16]$VkMap[$k] }
    return [uint16]0
}

function Get-ForegroundInfo {
    $hwnd = [VmDesktopWin32]::GetForegroundWindow()
    if ($hwnd -eq [IntPtr]::Zero) {
        $hwnd = [VmDesktopWin32]::GetShellWindow()
    }
    $title = [VmDesktopWin32]::GetTitle($hwnd)
    [uint32]$procId = 0
    [VmDesktopWin32]::GetWindowThreadProcessId($hwnd, [ref]$procId) | Out-Null
    $procName = ""
    if ($procId -gt 0) {
        try { $procName = (Get-Process -Id $procId -ErrorAction Stop).ProcessName } catch {}
    }
    $rect = New-Object VmDesktopWin32+RECT
    [VmDesktopWin32]::GetWindowRect($hwnd, [ref]$rect) | Out-Null
    return [ordered]@{
        ok = $true
        hwnd = $hwnd.ToInt64()
        title = $title
        process = $procName
        pid = [int]$procId
        rect = [ordered]@{
            x = $rect.Left; y = $rect.Top
            w = [Math]::Max(0, $rect.Right - $rect.Left)
            h = [Math]::Max(0, $rect.Bottom - $rect.Top)
        }
    }
}

function Get-UiSnapshot([int]$MaxElements = 80) {
    $MaxElements = [Math]::Max(5, [Math]::Min(200, $MaxElements))
    $fg = Get-ForegroundInfo
    $root = [System.Windows.Automation.AutomationElement]::RootElement
    $walker = [System.Windows.Automation.TreeWalker]::ControlViewWalker

    $windows = New-Object System.Collections.ArrayList
    $topWins = New-Object System.Collections.ArrayList
    # Direct .NET Process.GetProcesses() bypasses slow PowerShell cmdlet pipeline (~10x faster).
    $procMap = @{}
    foreach ($pr in ([System.Diagnostics.Process]::GetProcesses())) {
        $procMap[$pr.Id] = $pr.ProcessName
        $pr.Dispose()
    }
    try {
        $child = $walker.GetFirstChild($root)
        $winGuard = 0
        while ($null -ne $child -and $winGuard -lt 60) {
            $winGuard++
            try {
                $cur = $child.Current
                $r = $cur.BoundingRectangle
                $w = if ([double]::IsInfinity($r.Width) -or [double]::IsNaN($r.Width)) { 0 } else { [int][Math]::Round($r.Width) }
                $h = if ([double]::IsInfinity($r.Height) -or [double]::IsNaN($r.Height)) { 0 } else { [int][Math]::Round($r.Height) }
                $x = if ([double]::IsInfinity($r.X) -or [double]::IsNaN($r.X)) { 0 } else { [int][Math]::Round($r.X) }
                $y = if ([double]::IsInfinity($r.Y) -or [double]::IsNaN($r.Y)) { 0 } else { [int][Math]::Round($r.Y) }
                $pName = if ($procMap.ContainsKey([int]$cur.ProcessId)) { $procMap[[int]$cur.ProcessId] } else { "" }
                if (-not $cur.IsOffscreen -and $w -gt 0 -and $h -gt 0) {
                    $null = $windows.Add([ordered]@{
                        title = [string]$cur.Name
                        process = $pName
                        pid = [int]$cur.ProcessId
                        class_name = [string]$cur.ClassName
                        x = $x; y = $y; w = $w; h = $h
                    })
                    $null = $topWins.Add($child)
                }
            } catch {}
            $child = $walker.GetNextSibling($child)
        }
    } catch {}

    # Prioritize foreground window first, then remaining visible top-level windows (e.g., Shell_TrayWnd taskbar)
    $queue = New-Object System.Collections.Generic.Queue[object]
    $seenRoots = New-Object System.Collections.Generic.HashSet[int]
    if ($fg.hwnd -ne 0) {
        try {
            $fgEl = [System.Windows.Automation.AutomationElement]::FromHandle([IntPtr]$fg.hwnd)
            if ($null -ne $fgEl) {
                $queue.Enqueue($fgEl)
                $null = $seenRoots.Add([int]$fg.hwnd)
            }
        } catch {}
    }
    foreach ($tw in $topWins) {
        try {
            $nh = [int]$tw.Current.NativeWindowHandle
            if ($nh -eq 0 -or -not $seenRoots.Contains($nh)) {
                $queue.Enqueue($tw)
                if ($nh -ne 0) { $null = $seenRoots.Add($nh) }
            }
        } catch {}
    }

    $elements = New-Object System.Collections.ArrayList
    $lines = New-Object System.Collections.ArrayList
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $visited = 0
    $maxVisited = [Math]::Max(300, $MaxElements * 6)
    $interestingRoles = @("Button","Edit","Text","MenuItem","TabItem","ListItem","TreeItem","CheckBox","RadioButton","ComboBox","Hyperlink","Window","Document","DataItem","SplitButton","Slider","ToolBar")

    while ($queue.Count -gt 0 -and $elements.Count -lt $MaxElements -and $visited -lt $maxVisited -and $sw.ElapsedMilliseconds -lt 1500) {
        $el = $queue.Dequeue()
        $visited++
        try {
            $c = $el.Current
            $role = ($c.ControlType.ProgrammaticName -replace '^ControlType\.', '')
            $name = ([string]$c.Name).Trim()
            if ($name.Length -gt 96) { $name = $name.Substring(0, 96) }
            $autoId = ([string]$c.AutomationId).Trim()
            $r = $c.BoundingRectangle
            $validRect = (-not [double]::IsInfinity($r.Width)) -and (-not [double]::IsNaN($r.Width)) -and ($r.Width -gt 0) -and ($r.Height -gt 0)
            if ($validRect -and (-not $c.IsOffscreen) -and ($name -ne "" -or $autoId -ne "" -or $interestingRoles -contains $role)) {
                $x = [int][Math]::Round($r.X); $y = [int][Math]::Round($r.Y)
                $w = [int][Math]::Round($r.Width); $h = [int][Math]::Round($r.Height)
                $cx = $x + [int]($w / 2); $cy = $y + [int]($h / 2)
                if ($name -ne "" -or $role -eq "Edit" -or $role -eq "Button" -or $role -eq "Document") {
                    $ref = "@e$($elements.Count + 1)"
                    $val = ""
                    if (-not $c.IsPassword -and ($role -eq "Edit" -or $role -eq "ComboBox")) {
                        try {
                            $vp = $null
                            if ($el.TryGetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern, [ref]$vp)) {
                                $val = ([string]$vp.Current.Value)
                                if ($val.Length -gt 80) { $val = $val.Substring(0, 80) }
                            }
                        } catch {}
                    }
                    $null = $elements.Add([ordered]@{
                        ref = $ref
                        role = $role
                        name = $name
                        automation_id = $autoId
                        value = $val
                        enabled = [bool]$c.IsEnabled
                        focused = [bool]$c.HasKeyboardFocus
                        x = $x; y = $y; w = $w; h = $h; cx = $cx; cy = $cy
                    })
                    $lbl = if ($name) { "`"$name`"" } elseif ($autoId) { "#$autoId" } else { "" }
                    $null = $lines.Add("$ref [$role] $lbl ($cx,$cy)")
                }
            }
            $ch = $walker.GetFirstChild($el)
            $sibGuard = 0
            while ($null -ne $ch -and $sibGuard -lt 40 -and $queue.Count -lt $maxVisited) {
                $queue.Enqueue($ch)
                $ch = $walker.GetNextSibling($ch)
                $sibGuard++
            }
        } catch {}
    }

    return [ordered]@{
        ok = $true
        platform = "windows"
        session = [System.Diagnostics.Process]::GetCurrentProcess().SessionId
        screen = [ordered]@{ width = [VmDesktopWin32]::ScreenWidth(); height = [VmDesktopWin32]::ScreenHeight() }
        foreground = $fg
        windows = @($windows)
        count = $elements.Count
        elements = @($elements)
        snapshot = ($lines -join "`n")
        ms = [int]$sw.ElapsedMilliseconds
    }
}

function Invoke-DesktopInput($body) {
    $act = ([string]$body.action).Trim().ToLowerInvariant()
    $x = if ($null -ne $body.x) { [int][Math]::Round([double]$body.x) } else { -1 }
    $y = if ($null -ne $body.y) { [int][Math]::Round([double]$body.y) } else { -1 }
    $btn = if ($body.button) { ([string]$body.button).ToLowerInvariant() } else { "left" }

    switch ($act) {
        "move" {
            [VmDesktopWin32]::MouseMove($x, $y)
            return @{ ok = $true; action = $act; x = $x; y = $y }
        }
        "click" {
            [VmDesktopWin32]::MouseButton($x, $y, $btn, $true, $true)
            return @{ ok = $true; action = $act; x = $x; y = $y; button = $btn }
        }
        "right_click" {
            [VmDesktopWin32]::MouseButton($x, $y, "right", $true, $true)
            return @{ ok = $true; action = $act; x = $x; y = $y; button = "right" }
        }
        "double_click" {
            [VmDesktopWin32]::MouseButton($x, $y, $btn, $true, $true)
            Start-Sleep -Milliseconds 60
            [VmDesktopWin32]::MouseButton($x, $y, $btn, $true, $true)
            return @{ ok = $true; action = $act; x = $x; y = $y; button = $btn }
        }
        "drag" {
            $x2 = [int][Math]::Round([double]$body.x2)
            $y2 = [int][Math]::Round([double]$body.y2)
            $steps = if ($body.steps) { [Math]::Max(2, [Math]::Min(30, [int]$body.steps)) } else { 10 }
            [VmDesktopWin32]::MouseButton($x, $y, $btn, $true, $false)
            Start-Sleep -Milliseconds 30
            for ($i = 1; $i -le $steps; $i++) {
                $ix = [int][Math]::Round($x + ($x2 - $x) * $i / $steps)
                $iy = [int][Math]::Round($y + ($y2 - $y) * $i / $steps)
                [VmDesktopWin32]::MouseMove($ix, $iy)
                Start-Sleep -Milliseconds 12
            }
            [VmDesktopWin32]::MouseButton($x2, $y2, $btn, $false, $true)
            return @{ ok = $true; action = $act; x = $x; y = $y; x2 = $x2; y2 = $y2 }
        }
        "scroll" {
            $dir = if ($body.direction) { ([string]$body.direction).ToLowerInvariant() } else { "down" }
            $amt = if ($body.amount) { [Math]::Max(1, [Math]::Min(20, [int]$body.amount)) } else { 3 }
            $horiz = ($dir -eq "left" -or $dir -eq "right")
            $delta = if ($null -ne $body.dy -and [int]$body.dy -ne 0) {
                [int]$body.dy * 120
            } elseif ($dir -eq "up" -or $dir -eq "right") {
                $amt * 120
            } else {
                -$amt * 120
            }
            [VmDesktopWin32]::MouseWheel($x, $y, $delta, $horiz)
            return @{ ok = $true; action = $act; x = $x; y = $y; direction = $dir; delta = $delta }
        }
        "type" {
            $txt = [string]$body.text
            [VmDesktopWin32]::TypeUnicode($txt)
            return @{ ok = $true; action = $act; length = $txt.Length }
        }
        "key" {
            $vk = Resolve-Vk ([string]$body.key)
            if ($vk -eq 0) { return @{ ok = $false; error = "unknown_key"; key = [string]$body.key } }
            [VmDesktopWin32]::KeyVk($vk, $false)
            Start-Sleep -Milliseconds 20
            [VmDesktopWin32]::KeyVk($vk, $true)
            return @{ ok = $true; action = $act; key = [string]$body.key }
        }
        "hotkey" {
            $rawKeys = if ($body.keys -is [System.Array]) { $body.keys } else { ([string]$body.keys) -split '[+\s]+' | Where-Object { $_ } }
            $vks = @()
            foreach ($k in $rawKeys) {
                $vk = Resolve-Vk ([string]$k)
                if ($vk -eq 0) { return @{ ok = $false; error = "unknown_key"; key = [string]$k } }
                $vks += $vk
            }
            if ($vks.Count -eq 0) { return @{ ok = $false; error = "empty_hotkey" } }
            for ($i = 0; $i -lt $vks.Count - 1; $i++) { [VmDesktopWin32]::KeyVk($vks[$i], $false); Start-Sleep -Milliseconds 15 }
            [VmDesktopWin32]::KeyVk($vks[$vks.Count - 1], $false)
            Start-Sleep -Milliseconds 25
            [VmDesktopWin32]::KeyVk($vks[$vks.Count - 1], $true)
            for ($i = $vks.Count - 2; $i -ge 0; $i--) { Start-Sleep -Milliseconds 15; [VmDesktopWin32]::KeyVk($vks[$i], $true) }
            return @{ ok = $true; action = $act; keys = @($rawKeys) }
        }
        default {
            return @{ ok = $false; error = "unsupported_input_action"; action = $act }
        }
    }
}

$script:AppsCache = $null
$script:AppsCacheAt = [datetime]::MinValue

function Get-InstalledApps {
    $now = [datetime]::UtcNow
    if ($null -ne $script:AppsCache -and ($now - $script:AppsCacheAt).TotalSeconds -lt 30) {
        return $script:AppsCache
    }
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $list = New-Object System.Collections.ArrayList
    $roots = @(
        (Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs"),
        (Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs")
    )
    foreach ($root in $roots) {
        if (-not $root -or -not (Test-Path -LiteralPath $root)) { continue }
        foreach ($lnk in (Get-ChildItem -LiteralPath $root -Recurse -Filter "*.lnk" -ErrorAction SilentlyContinue)) {
            $name = $lnk.BaseName.Trim()
            if (-not $name -or $name -match '^(Uninstall|Remove|Help|Readme|Documentation)\b') { continue }
            if ($seen.Add($name)) {
                $null = $list.Add([ordered]@{ name = $name; path = $lnk.FullName; source = "start_menu" })
            }
        }
    }
    foreach ($bin in @("notepad", "mspaint", "calc", "cmd", "powershell", "explorer", "msedge")) {
        $cmdInfo = Get-Command $bin -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($null -ne $cmdInfo -and $cmdInfo.Source -and $seen.Add($bin)) {
            $null = $list.Add([ordered]@{ name = $bin; path = [string]$cmdInfo.Source; source = "system" })
        }
    }
    $sorted = @($list | Sort-Object { $_.name.ToLowerInvariant() })
    $script:AppsCache = [ordered]@{ ok = $true; platform = "windows"; count = $sorted.Count; apps = $sorted }
    $script:AppsCacheAt = $now
    return $script:AppsCache
}

function Get-NetworkConnections {
    $conns = New-Object System.Collections.ArrayList
    try {
        $ip = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
        $estCount = 0
        foreach ($c in $ip.GetActiveTcpConnections()) {
            if ($estCount -ge 30) { break }
            $estCount++
            $null = $conns.Add([ordered]@{
                state = [string]$c.State
                local_address = [string]$c.LocalEndPoint.Address
                local_port = [int]$c.LocalEndPoint.Port
                remote_address = [string]$c.RemoteEndPoint.Address
                remote_port = [int]$c.RemoteEndPoint.Port
            })
        }
        $lisCount = 0
        foreach ($l in $ip.GetActiveTcpListeners()) {
            if ($lisCount -ge 30) { break }
            $lisCount++
            $null = $conns.Add([ordered]@{
                state = "Listen"
                local_address = [string]$l.Address
                local_port = [int]$l.Port
                remote_address = ""
                remote_port = 0
            })
        }
    } catch {}
    return [ordered]@{ ok = $true; platform = "windows"; count = $conns.Count; connections = @($conns) }
}

function Send-JsonResp($resp, [int]$status, $obj) {
    $json = ($obj | ConvertTo-Json -Depth 6 -Compress)
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
    $resp.StatusCode = $status
    $resp.ContentType = "application/json; charset=utf-8"
    $resp.ContentLength64 = $bytes.Length
    $resp.OutputStream.Write($bytes, 0, $bytes.Length)
    $resp.OutputStream.Close()
}

if (-not (Get-NetFirewallRule -DisplayName "VmPool-DesktopAgent" -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -DisplayName "VmPool-DesktopAgent" -Direction Inbound -Protocol TCP -LocalPort $Port -RemoteAddress 10.0.2.2 -Action Allow -ErrorAction SilentlyContinue | Out-Null
}

$listener = New-Object System.Net.HttpListener
$listener.Prefixes.Add("http://+:$Port/")
$listener.Start()

try {
    while ($listener.IsListening) {
        $ctx = $listener.GetContext()
        $req = $ctx.Request
        $resp = $ctx.Response
        try {
            $method = $req.HttpMethod.ToUpperInvariant()
            $path = $req.Url.AbsolutePath.TrimEnd('/')
            if (-not $path) { $path = "/" }
            if ($Token -and $path -ne "/" -and $path -ne "/health") {
                $presented = [string]$req.Headers["X-Agent-Token"]
                if ($presented -cne $Token) {
                    Send-JsonResp $resp 401 ([ordered]@{ ok = $false; error = "unauthorized" })
                    continue
                }
            }
            $body = $null
            if ($method -eq "POST") {
                if ($req.ContentLength64 -gt 12582912) {
                    Send-JsonResp $resp 413 ([ordered]@{ ok = $false; error = "body_too_large" })
                    continue
                }
                $reader = New-Object System.IO.StreamReader($req.InputStream, [System.Text.Encoding]::UTF8)
                $rawBody = $reader.ReadToEnd()
                $reader.Close()
                if ($rawBody) { $body = $rawBody | ConvertFrom-Json }
            }

            if ($method -eq "GET" -and ($path -eq "/health" -or $path -eq "/")) {
                Send-JsonResp $resp 200 ([ordered]@{
                    ok = $true
                    session = [System.Diagnostics.Process]::GetCurrentProcess().SessionId
                    user = $env:USERNAME
                    host = $env:COMPUTERNAME
                    pid = $PID
                    auth = [bool]$Token
                    screen = [ordered]@{ width = [VmDesktopWin32]::ScreenWidth(); height = [VmDesktopWin32]::ScreenHeight() }
                })
            } elseif ($method -eq "GET" -and $path -eq "/foreground") {
                Send-JsonResp $resp 200 (Get-ForegroundInfo)
            } elseif ($method -eq "GET" -and $path -eq "/snapshot") {
                $maxQ = $req.QueryString["max"]
                $maxN = if ($maxQ) { [int]$maxQ } else { 80 }
                Send-JsonResp $resp 200 (Get-UiSnapshot -MaxElements $maxN)
            } elseif ($method -eq "GET" -and $path -eq "/clipboard") {
                $txt = ""
                try { $txt = [System.Windows.Forms.Clipboard]::GetText() } catch {}
                Send-JsonResp $resp 200 ([ordered]@{ ok = $true; text = [string]$txt })
            } elseif ($method -eq "POST" -and $path -eq "/clipboard") {
                $txt = if ($null -ne $body -and $null -ne $body.text) { [string]$body.text } else { "" }
                if ($txt -eq "") { [System.Windows.Forms.Clipboard]::Clear() } else { [System.Windows.Forms.Clipboard]::SetText($txt) }
                Send-JsonResp $resp 200 ([ordered]@{ ok = $true; length = $txt.Length })
            } elseif ($method -eq "POST" -and $path -eq "/launch") {
                $target = if ($body.url) { [string]$body.url } elseif ($body.app) { [string]$body.app } else { "" }
                if (-not $target) {
                    Send-JsonResp $resp 400 ([ordered]@{ ok = $false; error = "missing_app_or_url" })
                } else {
                    $spArgs = @{ FilePath = $target; PassThru = $true }
                    if ($body.args) { $spArgs["ArgumentList"] = [string]$body.args }
                    $proc = Start-Process @spArgs -ErrorAction Stop
                    Start-Sleep -Milliseconds 80
                    Send-JsonResp $resp 200 ([ordered]@{ ok = $true; launched = $target; pid = if ($proc) { [int]$proc.Id } else { 0 } })
                }
            } elseif ($method -eq "POST" -and $path -eq "/input") {
                $res = Invoke-DesktopInput $body
                $inputStatus = if ($res.ok) { 200 } else { 400 }
                Send-JsonResp $resp $inputStatus $res
            } elseif ($method -eq "GET" -and $path -eq "/logs") {
                $linesQ = $req.QueryString["lines"]
                $limit = if ($linesQ) { [Math]::Max(1, [Math]::Min(100, [int]$linesQ)) } else { 20 }
                $evts = @(Get-WinEvent -FilterHashtable @{ LogName = @("Application","System"); Level = @(1,2,3); StartTime = (Get-Date).AddHours(-24) } -MaxEvents $limit -ErrorAction SilentlyContinue)
                $crashes = @($evts | Where-Object { $_.Id -in @(1000,1001,1002) }).Count
                $entries = @($evts | ForEach-Object {
                    [ordered]@{
                        time = $_.TimeCreated.ToUniversalTime().ToString("o")
                        log = $_.LogName
                        id = [int]$_.Id
                        level = [string]$_.LevelDisplayName
                        provider = [string]$_.ProviderName
                        message = (([string]$_.Message) -replace '\s+', ' ').Trim().Substring(0, [Math]::Min(200, (([string]$_.Message) -replace '\s+', ' ').Trim().Length))
                    }
                })
                Send-JsonResp $resp 200 ([ordered]@{ ok = $true; count = $entries.Count; crashes = $crashes; entries = $entries })
            } elseif ($method -eq "GET" -and $path -eq "/apps") {
                Send-JsonResp $resp 200 (Get-InstalledApps)
            } elseif ($method -eq "GET" -and $path -eq "/network") {
                Send-JsonResp $resp 200 (Get-NetworkConnections)
            } elseif ($method -eq "GET" -and $path -eq "/processes") {
                $rawProcs = [System.Diagnostics.Process]::GetProcesses()
                $gui = New-Object System.Collections.ArrayList
                $allList = New-Object System.Collections.ArrayList
                foreach ($pr in $rawProcs) {
                    try {
                        $mb = [int][Math]::Round($pr.WorkingSet64 / 1MB)
                        $item = [ordered]@{ pid = $pr.Id; name = $pr.ProcessName; title = $pr.MainWindowTitle; mem_mb = $mb }
                        $null = $allList.Add($item)
                        if ($pr.MainWindowHandle -ne [IntPtr]::Zero) { $null = $gui.Add($item) }
                    } catch {} finally {
                        $pr.Dispose()
                    }
                }
                $top = @($allList | Sort-Object mem_mb -Descending | Select-Object -First 25)
                Send-JsonResp $resp 200 ([ordered]@{ ok = $true; gui_count = $gui.Count; gui = @($gui); top = $top })
            } elseif ($method -eq "POST" -and $path -eq "/file/push") {
                $rp = [string]$body.remote_path
                $b64 = [string]$body.content_base64
                if (-not $rp) {
                    Send-JsonResp $resp 400 ([ordered]@{ ok = $false; error = "missing_remote_path" })
                } else {
                    $parent = Split-Path -Parent $rp
                    if ($parent -and (-not (Test-Path $parent))) { New-Item -Force -ItemType Directory $parent | Out-Null }
                    $bytes = [Convert]::FromBase64String($b64)
                    [IO.File]::WriteAllBytes($rp, $bytes)
                    Send-JsonResp $resp 200 ([ordered]@{ ok = $true; remote_path = $rp; bytes = $bytes.Length })
                }
            } elseif ($method -eq "POST" -and $path -eq "/file/pull") {
                $rp = [string]$body.remote_path
                if (-not $rp -or (-not (Test-Path -LiteralPath $rp -PathType Leaf))) {
                    Send-JsonResp $resp 404 ([ordered]@{ ok = $false; error = "file_not_found"; remote_path = $rp })
                } else {
                    $bytes = [IO.File]::ReadAllBytes($rp)
                    if ($bytes.Length -gt 8388608) {
                        Send-JsonResp $resp 413 ([ordered]@{ ok = $false; error = "file_too_large"; bytes = $bytes.Length })
                    } else {
                        Send-JsonResp $resp 200 ([ordered]@{ ok = $true; remote_path = $rp; bytes = $bytes.Length; content_base64 = [Convert]::ToBase64String($bytes) })
                    }
                }
            } else {
                Send-JsonResp $resp 404 ([ordered]@{ ok = $false; error = "not_found"; path = $path })
            }
        } catch {
            try { Send-JsonResp $resp 500 ([ordered]@{ ok = $false; error = $_.Exception.Message }) } catch {}
        }
    }
} finally {
    $listener.Stop()
    $listener.Close()
}
