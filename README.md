# `@thinkseek/mobile-sandbox`

面向 AI Agent、端到端自动化测试与多平台 RL 训练的 **5 平台（Android / iOS / macOS / Windows / Linux）常驻 VM 与模拟器执行验证底座**。

**`v0.3.0` 交付 `5.0 MiB` 纯 Rust 单文件静态二进制运行时**（零 Node/V8 依赖：`1.01 ms` CLI 冷启动、`5.5–8.1 MiB` 网关常驻内存、`0.00%` 深空闲 CPU、`24,522 req/s` 32 并发吞吐），同时完整保留零 npm 依赖的 Node 22 ESM 库导出供 JS 生态直接引用。核心内置 **Cairn Z3 形式化内核**（`cairnc --emit-rust` + TS，`#![forbid(unsafe_code)]`，`75,744` 条证明用例）、统一 **norm1000 / SIMD Set-of-Marks / 单 RTT 动作观测信封**、语义 CLI（`mobile-sandbox init|doctor|vm ...`）、**`core` 3 工具默认 stdio MCP Server**、内置实时 Web 看板（`GET /ui`）、原子租约隔离、QMP 冻结快照与 **5 平台混合并行零 Base64 二进制 RL `VecEnv`**。

> **快速上手**：下载单文件二进制或源码编译，3 条命令本机拉起，详见 [docs/quickstart.md](docs/quickstart.md)。完整压测与双轨评测明细见 [BENCHMARK.md](BENCHMARK.md)。

```mermaid
flowchart LR
  Agent["AI Agent / CLI / RL Trainer / Browser /ui"] -->|"stdio MCP (core 3 tools)"| MCP["mobile-sandbox-mcp (5.0 MiB Rust binary)"]
  Agent -->|"mobile-sandbox vm ... (1–2.5ms CLI)"| CLI["mobile-sandbox (5.0 MiB Rust binary)"]
  CLI --> GW["Async Tokio HTTP/1.1 Gateway (127.0.0.1:8796 · /ui · 5.5–8.1 MiB RSS)"]
  MCP --> GW
  Spec["spec/sandbox_kernel.ca"] -->|"cairnc Z3 --emit-rust · 75,744 cases"| Kernel["rust/src/cairn_verified.rs (#![forbid(unsafe_code)])"]
  Kernel -->|"VM FSM · Action Guard · 5-OS Verifier · RL Step"| GW
  GW --> Fleet["rust/src/fleet.rs (Zero-Fork /proc · SIMD zlib-rs SoM · QMP Checkpoints)"]
  Fleet -->|"Native h2 gRPC + embedded MsUiDaemon (8–16ms)"| And["Android 16.1 / 15 KVM"]
  Fleet -->|"Keep-Alive Streamable Hub MCP (:7380)"| iOS["iOS 27.2 (optional x86Sim / native simctl)"]
  Fleet -->|"Hub MCP (:7381) + Direct Agent + Local OCR"| Mac["macOS 27.3.1 M1 (optional x86Sim)"]
  Fleet -->|"RFB 3.8 Incremental VNC + Session-1 HTTP Agent"| Win["Windows 11 24H2 KVM"]
  Fleet -->|"RFB 3.8 Incremental VNC + AT-SPI2/libXtst Agent"| Lin["Linux x86_64 KVM + ARM64"]
```

---

## 一、实测性能与双轨评测总览（`v0.3.0` · `x86_64` Linux 19 槽位常驻池）

### 1. 运行时开销：Node.js 22 (`v0.2.0`) vs 纯 Rust (`v0.3.0`)

| 指标 | Node.js 22 (`v0.2.0`) | 纯 Rust 单二进制 (`v0.3.0`) | 实测提升 |
| --- | ---: | ---: | ---: |
| **部署产物** | Node 22 + 28 ESM 文件 | **`5.0 MiB` 单文件二进制** | 零运行时依赖 |
| **CLI 冷启动 (`--help` p50)** | `107.56 ms` | **`1.01 ms`** | **`106.9×` 更快** |
| **CLI 热查池 (`vm status` p50)** | `126.45 ms` | **`2.54 ms`** | **`49.8×` 更快** |
| **网关常驻内存 (`VmRSS`)** | `154.8 MiB` | **`5.5–8.1 MiB`**（冷启 `5.5` / 跑完 5 端全测 `8.1`） | **`19.1×–28.1×` 更省内存** |
| **网关深空闲 CPU%** | `3.75%` | **`0.00%`** | 真零空闲（按需 SWR + 零 fork `/proc`） |
| **HTTP 32 并发吞吐 (`/vms/capabilities`)** | — | **`24,522 req/s`**（`p50 1.13 ms` / `p99 2.99 ms`，0 错误） | 4 线程 Tokio Keep-Alive |
| **HTTP 16 并发查池 (`/vms` 19 槽)** | `1.673 ms` p99 (单连) | **`12,510 req/s`**（`p50 0.95 ms` / 单连 `p99 0.647 ms`） | 无 V8 GC 尾延迟抖动 |
| **1080p PNG + SoM(80) 渲染** | `85.7 ms`（阻塞事件循环） | **`12.18 ms`**（SIMD `zlib-rs` + `spawn_blocking`） | **`7.0×` 更快**，零阻塞 |

### 2. 5 平台实测延迟与并行二进制 RL `VecEnv`（热态 `:8796`）

| 平台 | Fresh 抓帧 p50 | Cached 抓帧 p50 | UI 树 `snapshot` p50 | `foreground` p50 | 服务端 SoM p50 | 传输通道 |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| **Android 16.1 KVM** | **`45.19 ms`** | **`0.35 ms`** | **`7.97–15.79 ms`** | `62.6 ms` | `103.6 ms` | 原生 `h2` gRPC + 内置自动推送 `MsUiDaemon` |
| **iOS 27.2** | **`39.56 ms`** (JPEG) | **`0.30 ms`** | **`51.99–70.3 ms`** | **`55.62 ms`** | `77.7–150 ms` | Keep-Alive Streamable Hub MCP |
| **macOS 27.3.1 (M1)** | **`75.80 ms`** | **`1.76 ms`** | `524–535 ms` | `542–567 ms` | `129.7 ms` | Hub MCP + 本地 OCR + 直连 HTTP 代理 |
| **Windows 11 24H2** | **`31.33 ms`** (1080p) | **`1.93 ms`** | **`64.5–86.2 ms`** | **`2.70–5.58 ms`** | **`92.3 ms`** | RFB 3.8 增量脏矩形 VNC + Session-1 HTTP 代理 |
| **Linux Debian 12** | **`26.80 ms`** (1080p) | **`0.33 ms`** | **`20.7–24.4 ms`** | **`12.55 ms`** | **`61.2 ms`** | RFB 3.8 增量脏矩形 VNC + AT-SPI2/`libXtst` 代理 |

- **5 平台并发抓屏（`POST /vms/batch`）**：5 端同时 fresh 截屏 **`91.78 ms` p50**。
- **5 平台并行二进制 RL `VecEnv`（`POST /vms/env/batch`，`Accept: application/octet-stream`）**：5 端 × 6 轮 = `30/30` 步全通，相比 JSON Base64 实测节省 **`24.97%`** 线上传输带宽（`2,798 KB` vs `3,729 KB`/轮）。

### 3. 双轨实跑评测结论（详见 [BENCHMARK.md](BENCHMARK.md)）

| 评测套件 | 规模与模型 | 基线结果 | `mobile-sandbox` (`v0.3.0`) 结果 |
| --- | --- | --- | --- |
| **对抗蜜罐配对验证器 Eval** (`benchmarks/eval_baseline.mjs`) | 40 例 × 8 攻击/正样本家族，真实 LLM 裁判（`deepseek-v4-1-flash-261214`） | 仅看 UI `naive_baseline`：准确率 **`60.0%`**，假阳率 **`75.0%`**（15/20 攻击绕过） | `hardened_cascade`：准确率 **`100.0%` (40/40)**，**FPR `0.0%` / FNR `0.0%` / F1 `1.000`**；L0 零调用短路拦截 `9/20` 攻击，节省 **`22.5%`** 裁判调用 |
| **5 平台真实闭环与防作弊 Eval** | 15 例（每平台 3 项：UI 观测信封验证 + UTF-8 剪贴板/文件持久化验证 + RL `done` 假完成反作弊探针） | 无验证门控时假 `done` 可套取正奖励 | **`15/15 PASS (100%)`**：10/10 正向 `cairn_verified: true, score: 100` + 5/5 反向作弊被 Cairn Z3 硬拦（`terminated_fail`, `reward ≤ 0`, 终态后 `409 episode_done`） |
| **全 5 平台能力矩阵实机审计** (`npm run audit:5platforms`) | 79 项（5 OS 全动作 + 租约 `409` / 宿主机 `403` / 远端 `501` / 路径监狱 `403` / 代理令牌 `401` / QMP 冻结快照 / 并行二进制 RL） | — | **`78 PASS + 1 FALLBACK_PASS, 0 FAIL`** |

---

## 二、安装与快速启动

### 方式 A：直接下载预编译单文件二进制（推荐，Linux `x86_64`，零依赖）

```bash
curl -fsSL https://github.com/thinkseek/mobile-sandbox/releases/download/v0.3.0/mobile-sandbox-v0.3.0-linux-x86_64 -o ~/.local/bin/mobile-sandbox
chmod +x ~/.local/bin/mobile-sandbox
ln -sf ~/.local/bin/mobile-sandbox ~/.local/bin/mobile-sandbox-mcp
mobile-sandbox --version   # 0.3.0
```

### 方式 B：从源码编译纯 Rust 二进制（或使用 Node 22 ESM 库）

```bash
git clone https://github.com/thinkseek/mobile-sandbox.git
cd mobile-sandbox
cargo build --release --manifest-path rust/Cargo.toml
install -m 0755 rust/target/release/mobile-sandbox ~/.local/bin/mobile-sandbox
ln -sf ~/.local/bin/mobile-sandbox ~/.local/bin/mobile-sandbox-mcp
```

### 初始化并启动热池网关 + 实时 Web 看板

```bash
mobile-sandbox init                                    # 自动探测 KVM / ADB / QEMU 并生成本机 fleet.json
mobile-sandbox serve --host 127.0.0.1 --port 8796      # 启动热池网关与实时 Web 看板 (http://127.0.0.1:8796/ui)
mobile-sandbox doctor                                  # 探测全部 5 平台依赖与网关连通性
```

### 接入 AI Agent（stdio MCP）

同一二进制按 `argv[0]`（`mobile-sandbox-mcp`）或 `mobile-sandbox mcp` 自动进入 stdio JSON-RPC 2.0 模式。默认 `core` Profile 仅暴露 3 个 5 平台统一工具（`sandbox_vm_fleet` / `sandbox_vm_control` / `sandbox_vm_batch`），上下文零污染；按需切 `android`（+5 项 Android 扩展）或 `full`（全量工具）：

```json
{
  "mcpServers": {
    "mobile-sandbox": {
      "command": "mobile-sandbox-mcp",
      "env": {
        "MOBILE_SANDBOX_URL": "http://127.0.0.1:8796",
        "MOBILE_SANDBOX_MCP_PROFILE": "core"
      }
    }
  }
}
```

---

## 三、硬性前置要求（KVM 边界与逐平台门槛）

### 1. 是否刚需 KVM？结论与边界

- **生产全 5 平台运行：刚需 `/dev/kvm`（VT-x / AMD-V）**。Android KVM、Windows 11 24H2 KVM、Linux 桌面 + 嵌套 KVM，以及在旧内核宿主机上通过 Debian 13 宿主 VM 承载 iOS / macOS，均依赖硬件虚拟化 `/dev/kvm`。
- **日常 100% 免 root**：一次性将运行用户加入 `kvm` 组（`sudo usermod -aG kvm <user>`）即可，此后建盘、启停、扩槽、截屏、桌面代理、网关与监控全程用户态免 root（slirp NAT，无需网桥或 `iptables`）。
- **无 `/dev/kvm` 宿主机能力边界**：
  - **支持**：Linux `aarch64`（ARM64）多核 TCG 池（`qemu-system-aarch64 -M virt,gic-version=3 -accel tcg,thread=multi,tb-size=1024` + `iothread0`，见 [arm64-pool.sh](scripts/vm/arm64-pool.sh)）。
  - **仅限降级**：Android 支持软件 MTTCG-2 降级启动；Windows 11 24H2 与 iOS/macOS 宿主 VM **不支持无 KVM 生产运行**。

### 2. 宿主机与 5 平台逐项硬门槛

| 维度 / 平台 | 硬性要求 | 关键工程要点 |
| --- | --- | --- |
| **宿主机基础** | `x86_64` Linux + `/dev/kvm` rw + `systemd --user` (`loginctl enable-linger <user>`) | Rust 单二进制零外部运行时依赖；仅运行 JS 测试/脚本或导入 ESM 库时需 **Node.js `>= 22.18`** |
| **硬件与存储** | NVMe SSD（`aio=native,cache=none,discard=unmap`）+ 至少 `200 GB` 空余；建议按并发配齐核数/内存 | 黄金底包全部只读 `0444` + `qcow2` 稀疏 CoW 差分盘，秒级克隆且多槽共享母盘 |
| **用户态工具链** | `qemu-system-x86_64` + **`OVMF 2022.11+`（含 TPM2 & Secure Boot）** + **`swtpm`** + `ffmpeg` + `tesseract`（均可装在用户态 `<vm-tools>/bin/` 免 root） | 旧版 OVMF 2020.08 缺 TPM2 驱动会阻断 Win11 安装；本地 `tesseract` 可让 macOS OCR 零 SSH 直跑 |
| **Android 16.1 / 15** | Android SDK `emulator` + `adb` + KVM；AVD 固化 `immersive_mode_confirmations=confirmed` | Rust 二进制内置 `4.9 KB` `ms-ui-daemon.jar` 缺失自动 `adb push`（UI 树 `8–16 ms`）+ `PersistentAdbShell` |
| **iOS 27.2** | macOS 原生 `xcrun simctl`；或 Linux `Kernel >= 6.12` + `glibc >= 2.41` + 可选外部 `x86Sim` 适配器 | 低内核 Linux 可用 Debian 13 KVM 宿主 VM 转发 Hub `:7380`；本仓不分发 Apple 固件或 `x86Sim` 二进制 |
| **macOS 27.3.1 (M1)** | 同上可选外部 `x86Sim` 适配器 + guest 内 [macos-desktop-agent.pl](scripts/vm/macos-desktop-agent.pl) + [macos-agent-bridge.py](scripts/vm/macos-agent-bridge.py) | 桥接层仅放行 `10.0.2.2`；**合规红线**：Apple 许可限定系统仅用于 Apple 硬件，商用/分发前须自行确认合规 |
| **Windows 11 24H2** | **纯净完整版 Win11 ISO**（禁精简版，会缺终端服务）+ OVMF Secure Boot + `swtpm` TPM 2.0 + WHQL **VirtIO 驱动** + **关网卡 LSO** + **Session-1 桌面代理** | OpenSSH 在 Session 0 无法操作桌面 UI，须通过交互计划任务运行 [win-desktop-agent.ps1](scripts/vm/win-desktop-agent.ps1)（防火墙仅放行 `10.0.2.2`） |
| **Linux x86_64 桌面** | Debian 12 XFCE 1080p + LightDM 自动登录 + `python3-gi` + `gir1.2-atspi-2.0` + `libxtst6` + `xclip` + `wmctrl` | guest 内运行 `vm-linux-agent.service`（[linux-ui.py](scripts/vm/linux-ui.py) `serve --port 17711`）经 QEMU `hostfwd` 直连 |

---

## 四、统一 CLI 语义指令参考（`mobile-sandbox vm ...`）

所有 `vm` 子命令默认直连本机热池网关（`$MOBILE_SANDBOX_URL` 或 `http://127.0.0.1:8796`），响应耗时 `1–3 ms`；任意动作返回 `ok: false` 或 `verdict: "fail"` 时进程退出码为 `1`，可直接接入 CI 与自动化脚本。

### 1. 池状态、原子租约与并批

```bash
mobile-sandbox vm status [--fresh] [--json]                     # 查看全槽 STATE / CPU% / RAM / ACTIVE / BUSY / 租约
mobile-sandbox vm capabilities [slot]                           # 查看 5 平台能力矩阵、viewport 单位与真实边界
mobile-sandbox vm claim ios-1 --by agent-a --purpose "e2e" --ttl 60
mobile-sandbox vm release ios-1 --by agent-a
mobile-sandbox vm batch --json '[{"slot":"ios-1","op":"screenshot","format":"jpeg","fresh":true},{"slot":"win11-21","action":"foreground"}]'
```

### 2. 抓帧、SoM 标注与状态观测

```bash
mobile-sandbox vm screenshot win11-21 --out ./win.png --fresh   # 增量 VNC 即时抓帧（~31 ms）
mobile-sandbox vm screenshot macos-1 --som --out ./macos-som.png # 服务端 SIMD 5 平台 Set-of-Marks 编号框叠加
mobile-sandbox vm snapshot linux-11 --max 60 --table            # 输出编号 UI 节点表（@eN / @oN / @wN）
mobile-sandbox vm foreground macos-1                            # 别名: fg
mobile-sandbox vm logs android-a3 --lines 50                    # 含 crash / ANR 计数
mobile-sandbox vm processes win11-21                            # 别名: ps
mobile-sandbox vm apps macos-1
mobile-sandbox vm network linux-11
```

### 3. 全 5 平台语义/坐标交互与单 RTT 观测信封

`tap` / `click` / `double-click` / `right-click` 统一支持 **语义定位**（`@eN` / `@oN` / `@wN` / 控件文本，未命中自动返回 Top-5 模糊 `candidates[]`）与 **像素 / `norm1000` 坐标**：

```bash
# 语义点击（全 5 平台一致）
mobile-sandbox vm tap android-a3 "Search Settings"
mobile-sandbox vm tap ios-1 General
mobile-sandbox vm click win11-21 "Text Editor"
mobile-sandbox vm click macos-1 @w1
mobile-sandbox vm click linux-11 @e1 --right

# 0..1000 统一归一化坐标 + 单往返动作效果信封（一次返回 frame_changed / foreground / ui_diff）
mobile-sandbox vm click macos-1 500 500 --norm --observe diff --settle-ms 150
mobile-sandbox vm swipe ios-1 up
mobile-sandbox vm scroll win11-21 down --amount 3 --x 960 --y 540
mobile-sandbox vm drag linux-11 400 300 600 300 --steps 8

# 键盘（全 5 平台 UTF-8/中文）、组合热键、系统键、应用启动与剪贴板
mobile-sandbox vm type win11-21 "你好 mobile-sandbox"
mobile-sandbox vm key macos-1 escape
mobile-sandbox vm hotkey macos-1 cmd+space
mobile-sandbox vm button android-a3 home
mobile-sandbox vm launch win11-21 notepad.exe
mobile-sandbox vm clipboard linux-11 set "跨平台中文剪贴板"
mobile-sandbox vm location ios-1 39.9042 -122.4194
```

### 4. 文件互传、QMP 冻结快照、Cairn Z3 验证、5 平台 RL `VecEnv` 与录屏

```bash
# 文件互传（8 MiB 安全上限 + 宿主机 files/ 路径监狱）
mobile-sandbox vm push win11-21 ./fixture.json 'C:\Windows\Temp\fixture.json'
mobile-sandbox vm pull win11-21 'C:\Windows\Temp\fixture.json' ./pulled.json

# 检查点（Android gRPC / iOS & macOS sim_saved / Win11 & Linux QMP stop/cont 冻结 CoW 快照）
mobile-sandbox vm checkpoint linux-11 list
mobile-sandbox vm checkpoint linux-11 save clean_base
mobile-sandbox vm checkpoint linux-11 restore clean_base
mobile-sandbox vm checkpoint linux-11 delete clean_base

# 基线 + Cairn Z3 5 平台副作用验证（增量崩溃差分、UI/前台/剪贴板、文件与 SQLite 校验）
mobile-sandbox vm baseline win11-21
mobile-sandbox vm verify win11-21 --foreground notepad --ui Notepad --clipboard "验证"

# 跨 5 平台同构 Gymnasium / 零 Base64 二进制 RL VecEnv
mobile-sandbox vm env reset --slot linux-11 --json '{"obs_mode":"hybrid","max_steps":30}'
mobile-sandbox vm env step --slot linux-11 --json '{"action":"click","x":500,"y":500,"coord_space":"norm1000"}'
mobile-sandbox vm env stats

# 宿主 ffmpeg H.264 MP4 录屏（受 artifacts/ 路径监狱保护）与远端命令执行
mobile-sandbox vm record linux-11 start --out ./demo.mp4 --fps 6 --max-secs 30
mobile-sandbox vm record linux-11 stop
mobile-sandbox vm exec macos-1 -- sw_vers -productVersion
```

---

## 五、建池模板、CI 门禁与 ESM 库导出

### 1. 5 平台免 root 建池与持久化模板（[scripts/vm/](scripts/vm/)）

| 平台 | 运行形态 | 建池脚本与 systemd 模板 | 默认本机端口 |
| --- | --- | --- | --- |
| **Android** | Android 16.1 / 15 KVM + 内置 `MsUiDaemon` | [android-pool-launch.sh](scripts/vm/android-pool-launch.sh) · [vm-android@.service](scripts/vm/systemd/vm-android@.service) | ADB `5570..5576` / gRPC `8570..8576` |
| **iOS** | iOS 27.2（可选外部 `x86Sim` Hub 或 macOS `simctl`） | [x86sim-pool.service](scripts/vm/systemd/x86sim-pool.service) · [x86sim-hub-ios.service](scripts/vm/systemd/x86sim-hub-ios.service) | Hub `:7380` |
| **macOS** | macOS 27.3.1（可选外部 `x86Sim` + Perl 代理 + 桥接） | [x86sim-macos.service](scripts/vm/systemd/x86sim-macos.service) · [x86sim-hub-macos.service](scripts/vm/systemd/x86sim-hub-macos.service) · [macos-desktop-agent.pl](scripts/vm/macos-desktop-agent.pl) · [macos-agent-bridge.py](scripts/vm/macos-agent-bridge.py) · [vm-macos-agent-bridge.service](scripts/vm/systemd/vm-macos-agent-bridge.service) | Hub `:7381` / Agent `:17781..17782` |
| **Windows** | Windows 11 24H2 LTSC KVM（OVMF TPM2 + `swtpm` + VirtIO + Session-1 代理） | [vm-pool.sh](scripts/vm/vm-pool.sh) · [build-win11-unattend.py](scripts/vm/build-win11-unattend.py) · [win-desktop-agent.ps1](scripts/vm/win-desktop-agent.ps1) · [win-firstboot.ps1](scripts/vm/win-firstboot.ps1) · [win-seal-golden.ps1](scripts/vm/win-seal-golden.ps1) · [vm-pool@.service](scripts/vm/systemd/vm-pool@.service) | SSH `22221..22222` / RDP `33921..33922` / VNC `5921..5922` / Agent `17721..17722` |
| **Linux** | Debian 12 XFCE + 嵌套 KVM + HTTP/AT-SPI2/`libXtst` 代理；远端 ARM64 TCG | [vm-pool.sh](scripts/vm/vm-pool.sh) · [linux-ui.py](scripts/vm/linux-ui.py) · [vm-linux-agent.service](scripts/vm/systemd/vm-linux-agent.service) · [arm64-pool.sh](scripts/vm/arm64-pool.sh) · [arm64-vm@.service](scripts/vm/systemd/arm64-vm@.service) | SSH `22211..22214` / VNC `5911` / Agent `17711` / ARM64 `22301..22302` |

```bash
./scripts/vm/setup-5platforms.sh --platform all --apply   # 一键落盘目录、密钥与 systemd 用户单元模板
```

### 2. Local CI、全量实机审计与 Cairn 内核同步

```bash
npm run check:ci            # 5 段统一门禁（等价 GitHub Actions：语法 + 92 JS 单测 + Registry + Cairn Z3 + 74 Rust 单测）
npm run audit:5platforms    # 5 平台 79 项全量 Action × Observation × Stage 1–4 实机矩阵审计
npm run e2e:5platforms      # 5 平台基础联调与 /vms/batch 验活
npm run e2e:android         # Android 10 项 stdio MCP -> gRPC -> Cairn 闭环验活
npm run bench:5platforms    # 5 平台传输加速基准
npm run cairn:build         # 修改 spec/sandbox_kernel.ca 后用 cairnc 重新证明并同步 TS/Rust 内核
```

Node 22 零依赖 ESM 子路径导出（100% 向后兼容）：`@thinkseek/mobile-sandbox/{grpc,perception,fast-hierarchy,adb-shell,agent,android,ios,desktop,x86sim,vm-contract,vm-verifier,vm-rl,vm-fleet,evidence,kernel,vault,verifier,gateway,ui,rl,mcp}`。

---

## 六、安全与合规红线

- **回环最小暴露**：网关仅绑 `127.0.0.1`，严格校验回环 `Host` / `Origin` / `Sec-Fetch-Site`（`403`）、拦截 `text/plain` / `form` 简单跨站 POST（`415`）；所有桌面代理要求 `X-Agent-Token`（未授权 `401`）且防火墙白名单仅放行 `127.0.0.1` 与 QEMU `10.0.2.2`。
- **强隔离与路径监狱**：原子 `0600` 独占租约（非持有者 `409`）、宿主机承载 VM 写保护（`403`）、`file_push`/`file_pull` 锁死 `files/` 目录与 `8 MiB` 上限、`record` 锁死 `artifacts/` 目录（越界 `403`）。
- **人工接管硬熔断**：遇到 CAPTCHA、滑块、人机校验、支付确认或真实密码自动返回 `need_human`，绝不绕过风控；测试账号凭据仅存本机 `0600` `vault.json`（`.gitignore` 零入仓）。
