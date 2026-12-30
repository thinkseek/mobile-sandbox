# `@thinkseek/mobile-sandbox`

面向 AI Agent、端到端测试与 RL 训练的 **全平台（Android / iOS / macOS / Windows / Linux）沙箱与常驻 VM 池基础设施（零 npm 依赖，Node >= 22.18）**：保留 `EmulatorController` HTTP/2 gRPC 极速抓帧（`360×640 RGB888` **`17.1 ms / 58 FPS`**）与 QCOW2 CoW 秒级克隆，集成常驻 `MsUiDaemon`（UI 树 **`2,189 ms → 27.6 ms`**，**`-98.7%`**）、复用 `PersistentAdbShell`、Gym/VecEnv 风格 RL 环境（单槽 `hybrid` **`10.6 steps/s`**、`tree` **`14.6 steps/s`**）、纯 Node QMP 桌面驱动与 `x86Sim`（iOS 27.2 / macOS 27.3.1）驱动、**五合一 Cairn Z3 形式化验证内核**（`75,744` 条证明用例）及 **20 工具标准 stdio MCP Server**。

```mermaid
flowchart LR
  Agent["AI Agent / RL Trainer"] -->|"stdio JSON-RPC 2.0 (20 tools)"| MCP["src/mcp_server.mjs"]
  Agent -->|"HTTP / /vms/* / /env/* / /verify / MJPEG"| GW["src/gateway.mjs (127.0.0.1:8796)"]
  MCP --> GW
  Spec["spec/sandbox_kernel.ca"] -->|"cairnc Z3 2^32 + 75,744 native cases"| Kernel["src/generated/cairn_verified.ts"]
  Kernel -->|"VM FSM · Action Guard · Verifier · Loop · RL Step"| GW
  GW -->|"HTTP/2 gRPC (Android 15/16.1)"| Emu["Android KVM / Docker / Redroid"]
  GW -->|"x86Sim Driver (src/driver_x86sim.mjs)"| Apple["iOS 27.2 (vm-13 :7380) & macOS 27.3.1 (vm-14 :7381)"]
  GW -->|"QMP + SSH Driver (src/driver_desktop.mjs)"| Desk["Win11 24H2 KVM & Linux x86_64/ARM64"]
  GW -->|"Unified Fleet & Leases"| Fleet["src/vm_fleet.mjs (/vms/*)"]
  GW -->|"MsUiDaemon (27.6ms) + PersistentAdbShell"| DrvA["src/driver_android.mjs"]
  GW -->|"reset/step/observe/batch + trajectory"| RL["src/rl_env.mjs"]
  GW -->|"batched dumpsys · UI · notif · files · crash/ANR"| Ev["src/evidence_collector.mjs"]
  DrvA --> Vault["src/vault.mjs (0600 local only)"]
```

## 快速开始

### 1. 环境自检与全量验收（零安装）

```bash
node src/cli.mjs doctor     # 探测全部 5 平台（Android / iOS / macOS / Windows / Linux）能力
npm run vms                 # 查看全平台常驻池状态、CPU/内存占用、活跃连接与租约归属
npm run cairn:verify        # 零外部依赖校验 spec/sandbox_kernel.ca -> cairn_verified.ts SHA-256 链
npm run calibrate           # 15 项 Cairn 内核判决与 RL 终止不变量校验
npm test                    # 全套单元与集成测试（含硬件 gRPC、QMP/x86Sim、5 平台租约、RL VecEnv 与 20 工具 MCP）
node benchmarks/rl_bench.mjs # 25 项 n252 KVM Android 15 吞吐、延迟与硬件 RPC 实机基准
npm run e2e:android         # 10 项真机 Android 闭环验活（stdio MCP -> gRPC/Settings/Persona/SMS OTP -> Cairn 闭环）
npm run e2e:5platforms      # 5 平台实机联调验活（Android/iOS/macOS/Win11/Linux 实时截屏 + 探测 + /vms HTTP 租约闭环）
npm run audit:5platforms    # 5 平台全量 Action × Observation 信号矩阵实测（像素差分 / UI 树 / 前台 / 剪贴板 / 键鼠热键 / 崩溃日志）
npm run eval:export         # 导出 benchmarks/ 40 场景 8 大类不透明盲测分片
```

修改 [spec/sandbox_kernel.ca](spec/sandbox_kernel.ca) 后（需本机安装 `cairnc`）：

```bash
npm run cairn:build     # Z3 + LLVM 重新证明并同步 src/generated/cairn_verified.ts + cairn.proof.json
```

输出会明确探测：Android（`/dev/kvm`、`/dev/binder`、`docker`、`adb` 与推荐后端）以及 iOS（macOS `xcrun`/`simslim`/`lume`/`tart` 或 Linux 无头 Swift/C-FFI）。

### 2. Docker 一键启动（Linux + `/dev/kvm`）

```bash
cd docker
docker compose up -d --build
# 无 /dev/kvm 的宿主机改用软件 MTTCG-2 profile：
# docker compose --profile tcg up -d --build
curl -s http://127.0.0.1:8796/health
```

多槽位部署中，未指定槽位的 `/health` 会探测全部槽位，优先选择首个 `RUNNING`（其次为其他可连接槽位），并返回 `fleet_online`、`fleet_offline`、`fleet_size` 与逐槽位 `slots` 摘要。`?phone_id=u1` 严格探测并返回指定槽位，不会自动切换到 `u3`；原有 `?phone=u1` 参数继续兼容。

宿主机已加载 `binder_linux` 内核模块且需更高密度时，可启用可选 `redroid` 后端：

```bash
docker compose --profile redroid up -d
```

### 3. 免 Docker 宿主机运行（如 Kernel 5.4 / 无 Docker 的 KVM 主机）

```bash
# 1. 启动基座模拟器（无 /dev/kvm 时自动降级 MTTCG-2 -tb-size 512）
MOBILE_SANDBOX_AVD_HOME=/data/avd MOBILE_SANDBOX_AVD=sandbox_u1 ./scripts/android-launch.sh

# 2. 25ms / ~266MB QCOW2 CoW 克隆新隔离手机
MOBILE_SANDBOX_AVD_HOME=/data/avd ./scripts/android-clone.sh sandbox_u2 sandbox_u1

# 3. 启动网关（或直连已有 gRPC 端口，如 pa-phone-u1 的 8554）
MOBILE_SANDBOX_GRPC_URL=http://127.0.0.1:8554 node src/cli.mjs serve
```

### 4. 接入 AI Agent（stdio MCP）

```json
{
  "mcpServers": {
    "mobile-sandbox": {
      "command": "node",
      "args": ["/path/to/mobile-sandbox/src/mcp_server.mjs"],
      "env": {
        "MOBILE_SANDBOX_URL": "http://127.0.0.1:8796"
      }
    }
  }
}
```

提供 20 个标准工具：18 个 Android 移动端工具（`mobile_screenshot`、`mobile_tap`、`mobile_swipe`、`mobile_gesture`、`mobile_type`、`mobile_clipboard`、`mobile_launch`、`mobile_app`、`mobile_device`、`mobile_notifications`、`mobile_logcat`、`mobile_sms_send`、`mobile_sms_inbox`、`mobile_snapshot`、`mobile_persona`、`mobile_run_task`、`mobile_verify`、`mobile_env`）以及 2 个跨 5 平台常驻池工具（`sandbox_vm_fleet`、`sandbox_vm_control`）。

### 4.5 全 5 平台常驻池一键建池、看使用率与租约隔离

本仓内置全部 5 平台的免 root KVM / `x86Sim` 建池脚本与 systemd 模板（[scripts/vm/](scripts/vm/)）：

| 平台 | 运行形态 | 建池脚本 / 模板 | 默认入口 |
| --- | --- | --- | --- |
| **Android** | Android 16.1 (API 36.1) / Android 15 KVM + gRPC 快照 | [scripts/vm/android-pool-launch.sh](scripts/vm/android-pool-launch.sh) · [vm-android@.service](scripts/vm/systemd/vm-android@.service) | ADB `5570..5576` / gRPC `8570..8576` |
| **iOS** | iOS 27.2（iPhone 17 Pro，`x86Sim` 池 + Hub） | [x86sim-pool.service](scripts/vm/systemd/x86sim-pool.service) · [x86sim-hub-ios.service](scripts/vm/systemd/x86sim-hub-ios.service) | `http://127.0.0.1:7380`（`ios-1..4`） |
| **macOS** | macOS 27.3.1（MacBook Air M1，`x86Sim` + `X86SIM_RETAIL_GPU=1` 虚拟 Metal） | [x86sim-macos.service](scripts/vm/systemd/x86sim-macos.service) · [x86sim-hub-macos.service](scripts/vm/systemd/x86sim-hub-macos.service) | `http://127.0.0.1:7381`（`macos-1..2`） |
| **Windows** | Windows 11 24H2 LTSC KVM（OVMF Secure Boot + `swtpm` TPM 2.0 + 无人值守封装 + 5 项 slirp/KVM 加固） | [scripts/vm/vm-pool.sh](scripts/vm/vm-pool.sh) · [build-win11-unattend.py](scripts/vm/build-win11-unattend.py) · [win-firstboot.ps1](scripts/vm/win-firstboot.ps1) · [win-seal-golden.ps1](scripts/vm/win-seal-golden.ps1) | SSH `22221..22222` / RDP `33921..33922` / QMP |
| **Linux** | Debian 12/13 x86_64 KVM（1080p XFCE + 嵌套 KVM）+ 远端 ARM64 `aarch64` 池 | [scripts/vm/vm-pool.sh](scripts/vm/vm-pool.sh) · [scripts/vm/arm64-pool.sh](scripts/vm/arm64-pool.sh) · [vm-pool@.service](scripts/vm/systemd/vm-pool@.service) · [arm64-vm@.service](scripts/vm/systemd/arm64-vm@.service) | SSH `22211..22214` / 远端 `22301..22302` |

```bash
# 预览或初始化 5 平台目录、SSH 密钥与 user systemd 模板
./scripts/vm/setup-5platforms.sh --platform all           # 默认 --dry-run
./scripts/vm/setup-5platforms.sh --platform all --apply   # 落盘目录、密钥与 systemd 模板

# 查看全 5 平台实时使用情况（状态 / CPU% / RAM_MB / 外部连接 / 租约归属）
node src/cli.mjs vm status
curl -s http://127.0.0.1:8796/vms | jq .summary

# 占槽 / 截屏 / 执行 / 释槽（多 Agent 原子锁防撞车）
node src/cli.mjs vm claim ios-1 --by agent-a --purpose "iOS checkout test" --ttl 60
node src/cli.mjs vm screenshot macos-1 --out ./macos.png
node src/cli.mjs vm exec win11-21 -- hostname
node src/cli.mjs vm release ios-1 --by agent-a

# 一键实机验证全部 5 平台在线 + 真截屏 + /vms HTTP 租约与并行 /vms/batch
npm run e2e:5platforms
# 全 5 平台全量 Action × Observation 信号矩阵实测（UI 树 / 前台 / 剪贴板 / 启动 / 键鼠 / 滚动 / 日志 / 进程 / 快照 / 验证器 / 录屏）
npm run audit:5platforms
# 全 5 平台连接池与增量帧缓冲实机性能基准（对比冷路径加速比）
npm run bench:5platforms
```

新增子路径导出：
- `@thinkseek/mobile-sandbox/desktop`（常驻 `PersistentQmpClient`、RFB 3.8 增量 `PersistentVncClient`、常驻 `PersistentSshShell`、快速 Filter-0 PNG）
- `@thinkseek/mobile-sandbox/x86sim`（Keep-Alive HTTP/Streamable MCP 直连 `x86Sim Hub` + CLI 自动回退）
- `@thinkseek/mobile-sandbox/vm-fleet`（批量 `systemd` + SWR 租约同步叠加、5 平台连接池、`POST /vms/batch` 并行控制）

### 5. RL 环境（Gym/VecEnv）与高密度 Worker 池

```bash
# 从 golden AVD 在 /dev/shm tmpfs 一键拉起 4 个隔离 CoW worker（输出 MOBILE_SANDBOX_FLEET_JSON）
./scripts/android-pool.sh up --golden pa_phone_golden --count 4 --ram-mb 2048 --cores 2 --snapshot pa_ready
./scripts/android-pool.sh status
./scripts/android-pool.sh down

# 通过 HTTP 调用 RL 环境（支持 hybrid | vision | rgb888 | tree）
curl -s -X POST http://127.0.0.1:8796/env/reset -H 'Content-Type: application/json' \
  -d '{"snapshot":"pa_ready","obs_mode":"hybrid","disable_animations":true,"max_steps":30,"detect_crashes":true}'
curl -s -X POST http://127.0.0.1:8796/env/step -H 'Content-Type: application/json' \
  -d '{"action":"tap","element_id":1}'
curl -s -X POST http://127.0.0.1:8796/env/batch -H 'Content-Type: application/json' \
  -d '{"ops":[{"phone_id":"u1","op":"step","action":"back"},{"phone_id":"u2","op":"observe","obs_mode":"tree"}]}'
```

核心新增模块与导出：
- `@thinkseek/mobile-sandbox/fast-hierarchy`（常驻 `MsUiDaemon`，热态 `27.6 ms`）
- `@thinkseek/mobile-sandbox/adb-shell`（复用 `adb shell -T`）
- `@thinkseek/mobile-sandbox/rl`（`RlEnvironmentManager` + `POST /env/{reset,step,observe,batch}` + `GET /env/{trajectory,stats}`）
- `driver_ios.mjs` 补齐 `push`、`privacy`、`pbcopy`/`pbpaste`、`location`、`appearance`、`status_bar`、`terminate`、`uninstall`、`get_app_container`、`clone`、`addmedia`（macOS 生效，Linux 如实返回 `ios_host_required`）。

## 真实测试账号与状态管理

| 能力 | 命令示例 | 说明 |
| --- | --- | --- |
| **本地测试账号库** | `MOBILE_SANDBOX_ACCOUNT_PASSWORD=... node src/cli.mjs vault set demo --app pkg --user tester --phone 13800138000 --snapshot logged_in` | 严格 `0600` 写入 `.gitignore` 的 `vault.json`，列表输出自动掩码 |
| **OTP 短信注入/读取** | `node src/cli.mjs sms send --from 10690001 --text "OTP 482910"` / `sms inbox` | 走 `adb emu sms send` 与 `content://sms/inbox`，仅用于授权测试应用 |
| **设备画像** | `node src/cli.mjs persona --tz Asia/Shanghai --locale zh-CN --lat 31.23 --lon 121.47` | 设置时区、语言与 GPS 坐标 |
| **快照固化/恢复** | `node src/cli.mjs snapshot save logged_in` / `snapshot load logged_in` | 把注册登录后的真实状态存为可瞬时回滚快照 |
| **双模视觉执行** | `node src/cli.mjs agent --goal "打开设置并查看系统版本" --perception hybrid` | 同步喂 gRPC 截图 + 编号 UI 节点表，支持 `element_id` 接地 |
| **iOS Simulator 瘦身** | `./scripts/ios-simslim.sh <UDID> --dry-run`（仅 Apple Silicon macOS） | 默认白名单保留 `securityd`/`apsd`/`pasteboardd`/`nsurlsessiond`/`cookied`，瘦身后登录态与推送不坏 |

## Local CI & GitHub Actions

运行与远端 CI 完全一致的单一门禁入口（校验 Node >= 22、全部 `scripts/*.sh` 语法、`npm test`、`npm run check:registry`，以及在装有 `cairnc` 时执行可选 `npm run cairn:verify`）：

```bash
npm run check:ci        # 等价于 bash scripts/check-ci.sh
```

GitHub Actions 工作流 [.github/workflows/ci.yml](.github/workflows/ci.yml) 已启用，会在每个 PR 与 `main` 推送上自动执行 `bash scripts/check-ci.sh`。

## 安全边界

- **本地访问加固**：默认仅绑定 `127.0.0.1`；校验 `Host`/`Origin`/`Sec-Fetch-Site`（`403`）、拦截 `text/plain` 简单跨域 POST（`415`）、APK 安装路径强制 `realpath` 目录监狱、支持可选 `MOBILE_SANDBOX_TOKEN`（`timingSafeEqual`）。
- **人工接管硬熔断**：`vision_agent.mjs` 遇到 CAPTCHA、滑块、人机校验、支付确认或真实密码自动转为 `need_human`，绝不绕过反爬或风控。
- **零秘密入仓**：`vault.json`、`*.avd/`、`*.qcow2`、`*.apk`、`*.jks`、`.env` 全部默认 `.gitignore`。

竞品对照详情见 [BENCHMARK.md](BENCHMARK.md)。
