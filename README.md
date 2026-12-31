# `@thinkseek/mobile-sandbox`

面向 AI Agent、端到端自动化测试与 RL 训练的 **5 平台（Android / iOS / macOS / Windows / Linux）常驻 VM 与模拟器执行验证底座**。**v0.3.0 提供纯 Rust 单文件静态二进制运行时（5.1 MiB，零 Node/V8 依赖，7.3 MiB 常驻内存、0.00% 空闲 CPU、1.0 ms CLI 冷启动）**，同时保留完整零依赖 Node 22 ESM 库导出供 JS 生态直接引用。内置统一能力矩阵与 **norm1000 / SIMD Set-of-Marks / 单 RTT 动作观测信封**、语义 CLI（`mobile-sandbox init|doctor|vm ...`）、**`core` 3 工具默认 MCP Server**（支持 `android` / `full` Profile）、异步 HTTP/1.1 Keep-Alive 热池网关 + **实时 Web 看板（`GET /ui`）**、原子租约隔离、**Cairn Z3 5 平台副作用验证器**（`cairnc --emit-rust` + TS，`75,744` 条证明用例）、QMP 冻结原子快照与 **5 平台混合并行二进制 RL `VecEnv`**。

> **快速开始**：下载 Release 单文件二进制或源码编译（`cargo build --release --manifest-path rust/Cargo.toml`），详见 [docs/quickstart.md](docs/quickstart.md)。

```mermaid
flowchart LR
  Agent["AI Agent / CLI / RL Trainer / Browser /ui"] -->|"stdio MCP (core 3 tools)"| MCP["mobile-sandbox-mcp (Rust single binary)"]
  Agent -->|"mobile-sandbox vm ... (1–2.5ms CLI)"| CLI["mobile-sandbox (Rust single binary · 5.1 MiB)"]
  CLI --> GW["Async Tokio HTTP/1.1 Gateway (127.0.0.1:8796 · /ui Console · 7.3 MiB RSS)"]
  MCP --> GW
  Spec["spec/sandbox_kernel.ca"] -->|"cairnc Z3 --emit-rust · 75,744 cases"| Kernel["rust/src/cairn_verified.rs (#![forbid(unsafe_code)])"]
  Kernel -->|"VM FSM · Action Guard · 5-OS Verifier · RL Step"| GW
  GW --> Fleet["rust/src/fleet.rs (Zero-Fork /proc · SIMD zlib-rs SoM · QMP Checkpoints)"]
  Fleet -->|"Native h2 HTTP/2 gRPC + MsUiDaemon (20ms)"| And["Android 16.1 / 15 KVM"]
  Fleet -->|"x86Sim Hub MCP (:7380) · 39–61ms frame"| iOS["iOS 27.2 (optional x86Sim / native simctl)"]
  Fleet -->|"x86Sim Hub (:7381) + Direct Agent + Local OCR"| Mac["macOS 27.3.1 M1 (optional x86Sim)"]
  Fleet -->|"Native RFB 3.8 VNC + Session-1 HTTP Agent"| Win["Windows 11 24H2 KVM"]
  Fleet -->|"Native RFB 3.8 VNC + HTTP/AT-SPI2/libXtst Agent"| Lin["Linux x86_64 KVM + ARM64"]
```

---

## v0.3.0 纯 Rust 运行时实测对比（同机 `x86_64` Linux · 19 槽位常驻池）

| 指标 | Node.js 22 基线 (`v0.2.0`) | 纯 Rust 单二进制 (`v0.3.0`) | 实测提升 |
|---|---:|---:|---:|
| **部署产物** | Node 22 + 28 ESM 文件 | **5.1 MiB 单文件二进制** | 零运行时依赖 |
| **CLI 冷启动 (`--help` p50)** | `107.56 ms` | **`1.01 ms`** | **`106.9×` 更快** |
| **CLI 热查池 (`vm status` p50)** | `126.45 ms` | **`2.54 ms`** | **`49.8×` 更快** |
| **网关常驻内存 (`VmRSS`)** | `154.8 MiB` | **`7.3 MiB`** | **`21.1×` 更省内存** |
| **网关空闲 CPU%** | `3.75%` | **`0.00%`** | **真零空闲占用**（按需 SWR + 零 fork `/proc`） |
| **网关 `GET /vms` p99 尾延迟** | `1.673 ms` | **`0.647 ms`** | **`2.6×` 更稳**（无 V8 GC 抖动） |
| **1080p PNG + SoM(80) 渲染** | `85.7 ms`（阻塞事件循环） | **`12.18 ms`**（SIMD `zlib-rs` + 独立线程池） | **`7.0×` 更快**，零阻塞 |
| **5 平台全量实跑矩阵审计** | 78 PASS + 1 FALLBACK, 0 FAIL | **78 PASS + 1 FALLBACK, 0 FAIL** | 100% 行为等价 |

### 编译与安装纯 Rust 单二进制

```bash
cargo build --release --manifest-path rust/Cargo.toml
install -m 0755 rust/target/release/mobile-sandbox ~/.local/bin/mobile-sandbox
ln -sf ~/.local/bin/mobile-sandbox ~/.local/bin/mobile-sandbox-mcp
mobile-sandbox --version   # 0.3.0
```

---

## 一、硬性前置要求（为什么刚需 KVM + 逐平台门槛）

### 1. 是否刚需 KVM？结论与边界

- **生产/日常全 5 平台运行：刚需 `/dev/kvm`（VT-x / AMD-V）**。Android KVM、Windows 11 24H2 KVM、Linux 桌面 + 嵌套 KVM，以及在旧内核宿主机上通过 Debian 13 宿主 VM（`vm-13` / `vm-14`）承载 iOS 27.2 / macOS 27.3.1，全部强依赖硬件虚拟化 `/dev/kvm`。
- **全程免 root 运维**：仅需一次性把运行用户加入 `kvm` 组拿 `/dev/kvm` 读写权限（`sudo usermod -aG kvm <user>`），此后建盘、启停、扩槽、截屏、桌面代理、网关与监控 **100% 免 root**（用户态 slirp NAT，无需网桥或 `iptables`）。
- **无 `/dev/kvm` 主机的真实能力边界**（如无硬件虚拟化的普通云虚机）：
  - **支持**：Linux `aarch64`（ARM64）多核 TCG 池（`qemu-system-aarch64 -M virt,gic-version=3 -accel tcg,thread=multi,tb-size=1024` + `iothread0`，见 [arm64-pool.sh](scripts/vm/arm64-pool.sh)）。
  - **仅限降级**：Android 支持软件 MTTCG-2 降级启动（吞吐低，不适合重度 GUI/3D）；Windows 11 24H2 与 iOS/macOS 宿主 VM **不支持无 KVM 生产运行**。

### 2. 宿主机与 5 平台逐项硬门槛

| 维度 / 平台 | 硬性要求 | 说明与坑点 |
|---|---|---|
| **宿主机基础** | `x86_64` Linux + `/dev/kvm` rw + **Node.js `>= 22.18`** + `systemd --user` (`loginctl enable-linger <user>`) | Node 22 原生提供 `fetch`、`zlib.crc32`、`node:test`、`node:sqlite`；`linger=yes` 保证 SSH 退出/重启后全部常驻 VM 与网关自拉起 |
| **硬件与存储** | NVMe SSD（`aio=native,cache=none,discard=unmap`）+ 至少 `200 GB` 空余；建议单机 `>= 64 核 / 128 GiB RAM`（按并发扩缩） | 单槽典型分配：Win11 `16C/32G`、Linux 桌面 `16C/32G`、iOS/macOS 宿主 VM 各 `32C/64G`、Android `8C/6G`；黄金底包全部只读 `0444` + `qcow2` 稀疏 CoW 差分盘 |
| **用户态工具链** | `qemu-system-x86_64` + **`OVMF 2022.11+`（含 TPM2 & Secure Boot）** + **`swtpm`** + `ffmpeg` + `tesseract`（可全装在用户目录免 root） | 旧版 OVMF 2020.08 缺 TPM2 驱动会导致 Win11 安装硬阻断；宿主机无 root 解包 `/data01/vm-tools/bin/tesseract` 可让 macOS OCR 零 SSH 本地直跑 |
| **Android 16.1 / 15** | Android SDK `emulator` + `adb` + KVM；AVD 固化 `immersive_mode_confirmations=confirmed` 到快照 `pool_ready` | 搭配常驻 `MsUiDaemon`（UI 树 `20ms`）与 `PersistentAdbShell`；测试池 `android-a1..a4` 与生产云手机 `android-u1/u2` 严格隔离 |
| **iOS 27.2** | **Linux Kernel `>= 6.12` + `glibc >= 2.41`**（如 Debian 13 Trixie）+ `x86Sim v0.23.0+` + Apple iOS 27.2 `simruntime`（已完成 AOT） | 宿主机内核低于 6.12（如 Kernel 5.4）时，通过 KVM 跑 Debian 13 宿主 VM（`vm-13`）再转发 Hub `:7380`；多机池支持原生 `pool take/release` |
| **macOS 27.3.1 (M1)** | 同上 **Kernel `>= 6.12` + `glibc >= 2.41`** + `x86Sim v0.23.0+` + `X86SIM_RETAIL_GPU=1` + 零售固件 + guest 内 `macos-desktop-agent.pl` + `vm-14` `macos-agent-bridge.py` | `ikernel` 强制给 guest socket 绑 `%lo`，必须由宿主 VM 跑 [macos-agent-bridge.py](scripts/vm/macos-agent-bridge.py)（仅放行 `10.0.2.2`）再经 QEMU `hostfwd` 暴露 `:17781/:17782`；**合规红线**：Apple 软件许可限定系统仅用于 Apple 硬件，对外分发或商用前需自行合规确认 |
| **Windows 11 24H2** | **纯净完整版 Win11 ISO**（禁精简版，会缺终端服务导致 RDP 失败）+ OVMF Secure Boot + `swtpm` TPM 2.0 + WHQL **VirtIO 驱动** + **关网卡 LSO** + **Console Session-1 代理** + `tscon` 防断连黑屏 | OpenSSH 登录在 Session 0 无法操作桌面 UI，必须通过交互计划任务 `VmPool-DesktopAgent` 运行 [win-desktop-agent.ps1](scripts/vm/win-desktop-agent.ps1)（监听 `http://+:17777/` + 防火墙仅放行 `10.0.2.2`）并由 QEMU `hostfwd` 映射 `127.0.0.1:17721/17722`；关闭 NIC IPv4/IPv6 LSO 避免 slirp 大包卡死 |
| **Linux x86_64 桌面** | Debian 12 XFCE 1080p + LightDM 自动登录 + `xrdp` + `python3-gi` + `gir1.2-atspi-2.0` + `libxtst6` + `xdotool` + `xclip` + `wmctrl` + `xprop`；嵌套 KVM 需宿主机 `kvm_intel.nested=Y` & `kvm.ignore_msrs=Y` | guest 内运行 `vm-linux-agent.service`（[linux-ui.py](scripts/vm/linux-ui.py) `serve --port 17711`，预热 `Atspi` + `ctypes libXtst`），经 QEMU `hostfwd` `17711:17711` 直连 |

---

## 二、实测性能基线（热态 `:8796` 网关 5 轮压测 + 3 轮连跑耐力验真）

| 平台 | 截屏（热 / fresh p50） | UI 树 `snapshot` p50 | 高频交互 p50 | 文件传输 / 其他 | 传输通道 |
|---|---:|---:|---:|---:|---|
| **5 平台并行 `/vms/batch`** | **122.9 ms**（5 端并发） | — | — | 100/100 压测 0 错误 | 统一网关 `:8796`（启动自动 `prewarm`） |
| **Android 16.1 (`a1..a4`)** | — / **86.2 ms** (PNG) | **20.2 ms**（原 3,977ms） | `clipboard` **3.5ms** · `location` **4ms** · 语义点击 **51ms** | `push/pull` 93ms | HTTP/2 gRPC + `MsUiDaemon` + `PersistentAdbShell` |
| **iOS 27.2 (`ios-1..4`)** | **39.1 ms** (JPEG) / **61.1 ms** (PNG) | **70.6 ms**（AX 树） | 语义点击 **132ms** · `key` **39ms** | `net_log` 33ms | Keep-Alive Streamable MCP (`:7380`) |
| **macOS 27.3.1 (`m1..m2`)** | — / **62.6 ms** (PNG) | **50.2 ms** 热 / 494ms 冷（含原生 `CGWindowList` 窗口） | `/health` **3.2ms** · `/windows` **18.8ms** · `hotkey` **35ms** | `push/pull` **17ms** · `/apps` **11.7ms** | Hub MCP (`:7381`) + 本地 `tesseract` + 直连 Agent HTTP (`:17781/82`) |
| **Windows 11 (`w21..w22`)** | **6.9 ms** / **24.7 ms** (1080p PNG) | **137.9 ms** (UIAutomation) | `foreground` **8.2ms** · `scroll` **8.1ms** · `type` **8ms** · 语义点击 **31ms** | `push/pull` **15ms** · `processes` **24.1ms** · `launch` **126ms** | 常驻 VNC RFB + Session-1 HTTP Agent (`:17721/22`) |
| **Linux x86_64 (`l11`)** | **1.6 ms** / **17.0 ms** (1080p PNG) | **29.4 ms** (AT-SPI2) | `scroll` **6.9ms** · `click` **7.9ms** · 语义点击 **8ms** · `foreground` **11ms** | `push/pull` **12ms** · `launch` **88ms** · MP4 录屏 | 常驻 VNC RFB + HTTP/AT-SPI2/`libXtst` Agent (`:17711`) |

---

## 三、统一 CLI 语义指令参考（`mobile-sandbox vm ...`）

所有 `vm` 子命令默认优先走本机热池网关（`$MOBILE_SANDBOX_URL` 或 `http://127.0.0.1:8796`，享受毫秒级常驻连接池），网关未启动时自动回退直连本地 `VmFleetManager`（也可加 `--direct` 强制直连）。任何动作返回 `ok: false` 或 `verdict: "fail"` 时进程退出码为 `1`，方便脚本与 CI 直接串联。

推荐建一个 PATH 软链（免全局安装）：

```bash
ln -sf "$(pwd)/src/cli.mjs" ~/.local/bin/mobile-sandbox
ln -sf "$(pwd)/src/mcp_server.mjs" ~/.local/bin/mobile-sandbox-mcp
mobile-sandbox --help
mobile-sandbox vm --help
```

### 1. 池状态、防撞车租约与并批

```bash
mobile-sandbox vm status [--fresh] [--json]                     # 查看全部槽位 STATE / CPU% / RAM / ACTIVE / BUSY(N% CPU) / 租约
mobile-sandbox vm capabilities [slot]                           # 查看各平台能力矩阵、viewport 坐标单位与真实限制
mobile-sandbox vm claim ios-1 --by agent-a --purpose "e2e" --ttl 60
mobile-sandbox vm release ios-1 --by agent-a
mobile-sandbox vm batch --json '[{"slot":"ios-1","op":"screenshot","format":"jpeg","fresh":true},{"slot":"win11-21","action":"foreground"}]'
```

### 2. 观测与抓帧（支持 `fresh` / `settle` 解耦）

```bash
mobile-sandbox vm screenshot win11-21 --out ./win.png --fresh   # 绕过缓存即时抓帧（不阻塞等待动画）
mobile-sandbox vm screenshot macos-1 --som --out ./macos-som.png # 服务端全 5 平台零依赖 Set-of-Marks 编号框叠加
mobile-sandbox vm screenshot ios-1 --format jpeg --fresh --settle --out ./ios.jpg
mobile-sandbox vm snapshot linux-11 --max 60 --table            # 输出编号 UI 节点表（@eN / @oN / @wN）
mobile-sandbox vm foreground macos-1                            # 别名: fg
mobile-sandbox vm logs android-a1 --lines 50                    # 含 crash / ANR 计数
mobile-sandbox vm processes win11-21                            # 别名: ps
mobile-sandbox vm apps macos-1
mobile-sandbox vm network linux-11
```

### 3. 全 5 平台语义与坐标交互（自动区分 `target` 与 `x y`）

`tap` / `click` / `double-click` / `right-click` 统一支持 **语义定位**（`@eN`、`@oN`、`@wN` 或控件文本标签，缓存未命中自动刷新 `snapshot` 并返回 `matched` 坐标）与 **像素坐标**（传入两个数字或显式 `--x`/`--y`）：

```bash
# 语义点击（全 5 平台一致）
mobile-sandbox vm tap android-a1 "Search Settings"
mobile-sandbox vm tap ios-1 General
mobile-sandbox vm click win11-21 "Text Editor"
mobile-sandbox vm click macos-1 @w1                             # 点原生 CGWindowList 窗口
mobile-sandbox vm click linux-11 @e1 --right                    # 或 vm right-click / vm double-click

# 像素坐标、统一 0..1000 归一化坐标、单往返动作效果信封、拖拽、滑屏与滚轮
mobile-sandbox vm tap android-a1 270 202
mobile-sandbox vm click macos-1 500 500 --norm --observe diff   # 0..1000 统一坐标 + 单往返返回 frame_changed / foreground / ui_diff
mobile-sandbox vm swipe ios-1 up
mobile-sandbox vm scroll win11-21 down --amount 3 --x 960 --y 540
mobile-sandbox vm drag linux-11 400 300 600 300 --steps 8

# 键盘（全 5 平台支持 UTF-8/中文）、组合热键、系统按键、启动与剪贴板
mobile-sandbox vm type win11-21 "你好 mobile-sandbox"
mobile-sandbox vm key macos-1 escape
mobile-sandbox vm hotkey macos-1 cmd+space
mobile-sandbox vm button android-a1 home
mobile-sandbox vm launch android-a1 com.android.settings        # 自动识别 URL / 包名 / 桌面应用名
mobile-sandbox vm launch win11-21 notepad.exe
mobile-sandbox vm launch macos-1 https://example.com
mobile-sandbox vm clipboard linux-11 set "跨平台中文剪贴板"
mobile-sandbox vm clipboard linux-11 get
mobile-sandbox vm location ios-1 39.9042 116.4074               # 负数经度如 -122.4194 安全解析
```

### 4. 文件互传、检查点、确定性验证、MP4 录屏与命令执行

```bash
# 文件互传（8 MiB 安全上限，本地相对路径自动按调用方 cwd 解析）
mobile-sandbox vm push win11-21 ./fixture.json 'C:\Windows\Temp\fixture.json'
mobile-sandbox vm pull win11-21 'C:\Windows\Temp\fixture.json' ./pulled.json
mobile-sandbox vm push linux-11 ./run.sh /tmp/run.sh

# 快照检查点（Android gRPC / iOS & macOS sim_saved / Win11 & Linux CoW overlay）
mobile-sandbox vm checkpoint linux-11 list
mobile-sandbox vm checkpoint linux-11 save clean_base
mobile-sandbox vm checkpoint linux-11 restore clean_base
mobile-sandbox vm checkpoint linux-11 delete clean_base

# 跨 5 平台基线 + 实证副作用验证（Cairn Z3 裁决内核，支持增量崩溃差分、文件 SHA-256 与 SQLite 查询）
mobile-sandbox vm baseline win11-21
mobile-sandbox vm verify win11-21 --foreground notepad --ui Notepad --clipboard "验证"

# 跨 5 平台同构 Gymnasium / 二进制 RL VecEnv（支持单次 /vms/env/batch 混训多 OS）
mobile-sandbox vm env reset --slot macos-1 --json '{"obs_mode":"hybrid","max_steps":30}'
mobile-sandbox vm env step --slot macos-1 --json '{"action":"click","x":500,"y":500,"coord_space":"norm1000"}'
mobile-sandbox vm env stats

# 统一宿主 ffmpeg H.264 MP4 录屏
mobile-sandbox vm record linux-11 start --out ./demo.mp4 --fps 6 --max-secs 30
mobile-sandbox vm record linux-11 stop

# 远端命令执行 & 原始 28 动作 JSON 透传
mobile-sandbox vm exec macos-1 -- sw_vers -productVersion
mobile-sandbox vm action android-a1 --json '{"action":"foreground"}'
```

---

## 四、快速开始与全量验收

### 1. 环境自检与一键验收（零外部 npm 依赖）

```bash
npm run doctor              # 探测全部 5 平台（KVM / QEMU / OVMF / swtpm / ADB / x86Sim Hub / 黄金底包）
npm run vms                 # 查看 19 槽位实时状态、CPU/内存、连接数、BUSY 负载与租约
npm run check:ci            # 完整本地 CI（bash/python/perl 语法 + 90 单测 + Registry + Cairn Z3 校验与 lint）
npm run audit:5platforms    # 5 平台 67 项全量 Action × Observation 实机矩阵验收（含语义点击/文件互传/录屏/验证）
npm run e2e:5platforms      # 5 平台基础联调与 /vms/batch 验活
npm run e2e:android         # Android 10 项 stdio MCP -> gRPC -> Cairn 闭环验活
npm run bench:5platforms    # 5 平台连接池与增量帧缓冲加速基准
npm run calibrate           # 15 项 Cairn Z3 内核判决与 RL 终止不变量校验
```

修改 [spec/sandbox_kernel.ca](spec/sandbox_kernel.ca) 后（需本机安装 `cairnc`）：

```bash
npm run cairn:build         # Z3 + LLVM 重新证明并同步 src/generated/cairn_verified.ts + cairn.proof.json
```

### 2. 启动常驻网关与接入 AI Agent（stdio MCP）

```bash
node src/cli.mjs serve --host 127.0.0.1 --port 8796   # 启动即后台 prewarm 全部空闲槽位连接池
```

MCP 配置（支持按需 Profile：`MOBILE_SANDBOX_MCP_PROFILE=core` 默认仅暴露 3 个 5 平台统一工具 `sandbox_vm_fleet` / `sandbox_vm_control` / `sandbox_vm_batch`；`android` 额外挂载 5 个 Android 专属扩展；`full` 暴露全量 21 工具，向后兼容直调）：

```json
{
  "mcpServers": {
    "mobile-sandbox": {
      "command": "node",
      "args": ["/path/to/mobile-sandbox/src/mcp_server.mjs"],
      "env": {
        "MOBILE_SANDBOX_URL": "http://127.0.0.1:8796",
        "MOBILE_SANDBOX_MCP_PROFILE": "core"
      }
    }
  }
}
```

### 3. 5 平台免 root 建池与持久化模板（[scripts/vm/](scripts/vm/)）

| 平台 | 运行形态 | 建池脚本与 systemd 模板 | 默认本机端口 |
|---|---|---|---|
| **Android** | Android 16.1 (API 36.1) / 15 KVM + `MsUiDaemon` | [android-pool-launch.sh](scripts/vm/android-pool-launch.sh) · [vm-android@.service](scripts/vm/systemd/vm-android@.service) | ADB `5570..5576` / gRPC `8570..8576` |
| **iOS** | iOS 27.2 (`iPhone 17 Pro`, `x86Sim` 池 + Hub) | [x86sim-pool.service](scripts/vm/systemd/x86sim-pool.service) · [x86sim-hub-ios.service](scripts/vm/systemd/x86sim-hub-ios.service) | Hub `:7380` (`ios-1..4`) |
| **macOS** | macOS 27.3.1 (M1 零售 + 虚拟 Metal + Perl 代理 + 桥接) | [x86sim-macos.service](scripts/vm/systemd/x86sim-macos.service) · [x86sim-hub-macos.service](scripts/vm/systemd/x86sim-hub-macos.service) · [macos-desktop-agent.pl](scripts/vm/macos-desktop-agent.pl) · [macos-agent-bridge.py](scripts/vm/macos-agent-bridge.py) · [vm-macos-agent-bridge.service](scripts/vm/systemd/vm-macos-agent-bridge.service) | Hub `:7381` / Agent `:17781..17782` |
| **Windows** | Windows 11 24H2 LTSC KVM（OVMF TPM2 + `swtpm` + VirtIO + Session-1 代理） | [vm-pool.sh](scripts/vm/vm-pool.sh) · [build-win11-unattend.py](scripts/vm/build-win11-unattend.py) · [win-desktop-agent.ps1](scripts/vm/win-desktop-agent.ps1) · [win-firstboot.ps1](scripts/vm/win-firstboot.ps1) · [win-seal-golden.ps1](scripts/vm/win-seal-golden.ps1) · [vm-pool@.service](scripts/vm/systemd/vm-pool@.service) | SSH `22221..22222` / RDP `33921..33922` / VNC `5921..5922` / Agent `17721..17722` |
| **Linux** | Debian 12 XFCE + 嵌套 KVM + HTTP/AT-SPI2/`libXtst` 代理；远端 ARM64 TCG | [vm-pool.sh](scripts/vm/vm-pool.sh) · [linux-ui.py](scripts/vm/linux-ui.py) · [vm-linux-agent.service](scripts/vm/systemd/vm-linux-agent.service) · [arm64-pool.sh](scripts/vm/arm64-pool.sh) · [arm64-vm@.service](scripts/vm/systemd/arm64-vm@.service) | SSH `22211..22214` / VNC `5911` / Agent `17711` / ARM64 `22301..22302` |

```bash
./scripts/vm/setup-5platforms.sh --platform all           # 预览目录、SSH 密钥与 user systemd 模板
./scripts/vm/setup-5platforms.sh --platform all --apply   # 落盘全部模板
```

### 4. Docker / 免 Docker Android 与 RL Gym/VecEnv

```bash
# Docker 一键启动 Android KVM（无 /dev/kvm 可改用 --profile tcg；有 binder_linux 可用 --profile redroid）
cd docker && docker compose up -d --build

# 免 Docker 高密度 /dev/shm tmpfs 4-worker Android CoW 池
./scripts/android-pool.sh up --golden android_golden --count 4 --ram-mb 2048 --cores 2 --snapshot ready

# RL HTTP 接口（hybrid | vision | rgb888 | tree；单槽 hybrid 10.6 steps/s，tree 14.6 steps/s）
curl -s -X POST http://127.0.0.1:8796/env/reset -H 'Content-Type: application/json' \
  -d '{"snapshot":"ready","obs_mode":"hybrid","disable_animations":true,"max_steps":30,"detect_crashes":true}'
curl -s -X POST http://127.0.0.1:8796/env/step -H 'Content-Type: application/json' -d '{"action":"tap","element_id":1}'
```

子路径导出：`@thinkseek/mobile-sandbox/{grpc,perception,fast-hierarchy,adb-shell,agent,android,ios,desktop,x86sim,vm-fleet,evidence,kernel,vault,verifier,gateway,rl,mcp}`。

---

## 五、账号、OTP、快照与安全边界

- **本地测试账号库**：`MOBILE_SANDBOX_ACCOUNT_PASSWORD=... mobile-sandbox vault set demo --app pkg --user tester --phone 13800138000 --snapshot logged_in`（严格 `0600` 写入 `.gitignore` 的 `vault.json`，列表输出自动掩码）。
- **OTP / 画像 / 快照**：支持 `sms send/inbox`、`persona --tz --locale --lat --lon`、`snapshot save/load` 与 `agent --goal ... --verify-*` 闭环自纠。
- **网络与权限最小化**：全部端口仅绑 `127.0.0.1`；全部桌面 HTTP 代理严格白名单仅放行 `127.0.0.1` 与 QEMU slirp 宿主 `10.0.2.2`；网关严格校验回环 `Host`/`Origin`/`Sec-Fetch-Site`（`403`）、拦截 `text/plain` 简单跨站 POST（`415`）、APK 与文件传输路径强制 `realpath` 监狱。
- **人工接管硬熔断**：遇到 CAPTCHA、滑块、人机校验、支付确认或真实密码自动返回 `need_human`，绝不绕过风控。
- **零秘密入仓**：`vault.json`、`*.avd/`、`*.qcow2`、`*.apk`、`*.jks`、`.env`、`*.key` 全部 `.gitignore`。

## 六、Local CI 与 GitHub Actions

```bash
npm run check:ci    # 单一门禁入口（等价于 GitHub Actions .github/workflows/ci.yml）
```

竞品与历史基线对照见 [BENCHMARK.md](BENCHMARK.md)。
