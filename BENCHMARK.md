# 竞品对标与四态裁决（`HEAD` 双向核验）

本表基于 `2026-12-24` 对 `thinkseek/pa` 与 `nwverse/persona` 当前源码的实地核验，对照 10 个主流开源/商业移动沙箱方案，按 `ResearchVerdict` 四态收口：**更好替换 / 真缺失新增 / 加固 / 我方已更强直删**。

## 5 秒结论

没有单个现成开源方案同时具备「**HTTP/2 gRPC 极速抓帧 + QCOW2 CoW 秒级快照克隆 + 视觉/UI 树双模感知 + 真实测试账号/OTP 环境 + iOS Simulator 瘦身 + 零依赖 MCP**」。`mobile-sandbox` 保留我方已在 `n252` 实测跑通的 gRPC 与 CoW 核心（无 `/dev/kvm` 的 MTTCG-2 模式下实测 `PAUSED→RUNNING` **`2 ms`**、全分辨率 540×960 PNG 连抓 10 帧 **`597 ms / 17 FPS`**、克隆增量 **`266 MB`**），只吸收竞品里真正缺失的能力。

## `n252` 实机基准与关键发现（`2026-12-24` 实测）

| 指标 | 实测值 | 工程结论 |
| --- | --- | --- |
| 宿主机虚拟化 | `kvm=false`（当前账号无 `/dev/kvm` 读写权限）、`binder=false`、`docker=false` | `n252` 需走 `kvm-host-tcg`（授 `/dev/kvm` 后切 `kvm-host`）；`redroid` 仅适用于带 `binder_linux` 的主机 |
| `pa-phone-u1` 真实镜像 | Android `10`（SDK `29`），`x86_64/x86`，`native_bridge=0`，`arm64_capable=false` | 虽 systemd 描述写 Android 14 ARM64-bridge，实测**无法装纯 ARM64 商业包**；真实商业 App 沙箱需迁至含 `arm64-v8a` 转译的 API 34+ 镜像或真 ARM64 设备 |
| `PAUSED → RUNNING` 唤醒 | `2 ms`（gRPC `setVmState`） | 远优于冷启或重 X11/noVNC 方案 |
| 10 帧 540×960 PNG 抓帧 | `597 ms`（`17 FPS`，均值 `296 KB/帧`，软件 MTTCG-2） | 仍显著快于 `adb screencap`（单帧通常 `500–1200 ms`） |
| `uiautomator dump` | 超时（`4510 ms`，`0` 节点） | `vision_agent.mjs` 已加 `1.8s` 超时 + 自动熔断降级至纯 gRPC `vision` 模式，防止每步被卡死 `4.5s` |

## 竞品全景对照表

| 能力维度 | 对标方案（许可 / 路线） | 对方实证特征 | 我方原 `HEAD` 现状 | 四态裁决 | `mobile-sandbox` 落地 |
| --- | --- | --- | --- | --- | --- |
| **抓帧与触控通道** | `budtmo/docker-android`（非纯 OSI）、`midscene`、`mobile-mcp` | 走 `adb screencap` 或 Appium WDA，单步常见 `1–3s` | [grpc_client.mjs](file:///home/tiger/projects/pa/phone-gateway/grpc_client.mjs) 直连 `EmulatorController` HTTP/2 gRPC，MTTCG-2 实测 `597 ms / 10 帧`、`PAUSED→RUNNING` `2 ms` | **我方已更强** | 保留零依赖 HTTP/2 gRPC 为主通道，不退回 ADB 截图/Appium |
| **容器打包与内核适配** | `google/android-emulator-container-scripts`、`redroid/redroid` | Google 提供 KVM Dockerfile；`redroid` 走 LXC + `binder_linux` | 仅有 `n252` 裸机脚本 [pa-phone-launch.sh](file:///data01/pa-phones/bin/pa-phone-launch.sh)，无 Docker/Compose；`n252` 内核 `5.4` 无 `binder_linux` 且无 `docker` | **真缺失新增** | [Dockerfile.android-kvm](docker/Dockerfile.android-kvm) + [docker-compose.yml](docker/docker-compose.yml)（默认 `android-kvm`，可选 `redroid` profile），并保留免 Docker `kvm-host` 脚本 |
| **UI 感知与点击精度** | `droidrun/Mobilerun`（MIT）、`Maestro` | 融合无障碍树与截图，降低坐标幻觉 | [phone_agent.mjs](file:///home/tiger/projects/pa/phone-gateway/phone_agent.mjs) 仅喂截图给 VLM 猜坐标 | **真缺失新增** | [hybrid_perception.mjs](src/hybrid_perception.mjs) + [vision_agent.mjs](src/vision_agent.mjs)：同帧抓 gRPC 截图与 UIAutomator 节点表，支持 `element_id` 接地与 `FrameChangeTracker` 静止帧跳过 |
| **Agent 标准化接入** | `mobile-next/mobile-mcp`（Apache-2.0） | 提供 stdio MCP server 对接 Claude Code / Cursor / Codex | 仅自有 HTTP REST + MJPEG，缺标准 MCP server | **真缺失新增** | [mcp_server.mjs](src/mcp_server.mjs)：零依赖 stdio JSON-RPC 2.0，薄包装网关 REST，零重复逻辑 |
| **测试账号与 OTP 真实度** | `AgentEnv`、`AndroidWorld`、`Limrun`、`Corellium` | 预登录快照秒级 fork、ADB 注入动态 SMS OTP、凭据保险箱 | 有 QCOW2 CoW（`2.3 GB → 266 MB`）与真实 Cookie 桥，但缺 SMS OTP、Persona 设置与 `0600` 凭据保险箱 | **真缺失新增** | [driver_android.mjs](src/driver_android.mjs)（`adb emu sms send` / `content://sms/inbox` / `timezone` / `locale` / `geo fix`）+ [vault.mjs](src/vault.mjs)（`0600` 隔离、日志脱敏、永不入仓） |
| **iOS Simulator 瘦身与双端** | `MobAI-App/simslim`（MIT）、`trycua/lume`、`cirruslabs/tart` | `simslim` 写 `disabled.plist`（内存 `4.0→0.9 GB`、进程 `258→70`）；`lume`/`tart` 跑 Apple Silicon VM | [ios.py](file:///home/tiger/projects/pa/tests/e2e/ios.py) 仅离屏渲染 SwiftUI；[apple-linux.sh](file:///data01/work/persona/scripts/ci/apple-linux.sh) 覆盖 Linux Swift 6.2 + C-FFI | **真缺失新增** | [driver_ios.mjs](src/driver_ios.mjs) + [ios-simslim.sh](scripts/ios-simslim.sh)：macOS 走 `simctl` + `simslim`（默认白名单保住 `securityd`/`apsd`/`pasteboardd`/`nsurlsessiond`/`cookied`）；Linux 如实走无头 Swift/C-FFI，绝不在非 Apple 硬件跑 Apple SDK |
| **ARM64 真包诊断** | 社区 `redroid` `ndk_translation` / `libhoudini` | 转译运行 ARM64 应用 | 缺乏运行时 ABI/native bridge 探针 | **加固** | `probeDeviceCapabilities` 输出 `abilist`、`native_bridge` 与 `arm64_capable` |
| **静止帧编码与自动休眠** | `budtmo`（重 X11 + noVNC 常驻吃 CPU） | 持续渲染编码 | [server.mjs](file:///home/tiger/projects/pa/phone-gateway/server.mjs) 持久 `ffmpeg` MJPEG + 空闲自动 `PAUSED` | **我方已更强 + 加固** | 保留并新增 `frameDigest` 重复帧跳过（`skipped_duplicates` 指标可观测） |
| **高风险人工接管安全闸** | 多数竞品依赖模型自觉 | 无硬性拦截 | [phone_agent.mjs](file:///home/tiger/projects/pa/phone-gateway/phone_agent.mjs) 硬拦 CAPTCHA/支付/真实密码转 `need_human` | **我方已更强** | 原样保留；移除浏览器反检测伪装，仅服务授权测试与合法账号环境 |

## 选型红线

- **性能优先**：默认不引入 `Appium`、`X11`、`noVNC` 或任何 npm 运行时依赖（`node_modules = 0`）。
- **合规优先**：严守 Apple SDK 协议（iOS UI 模拟仅在 Apple Silicon macOS 运行），严守 `need_human`（绝不绕过公网 CAPTCHA / 风控 / 支付确认）。
- **真实度优先**：测试账号由你自行注册在本地 `0600` [vault.json](src/vault.mjs) 并固化进私有 CoW 快照，镜像与 Git 仓零秘密。

## 开放式长程验证与防刷分（Cairn `.ca` 形式化裁判核）

业界对标：
- **形式化/DSL 监控**：`AgentLTL`（FO-LTL 轨迹检查，无裁判稠密奖励）、`AgentSpec`（触发-谓词-强制执行 DSL）、`VeriGuard`（离线形式化验证转在线守卫）、`NeMo Guardrails / Colang`、`DSPy Assertions`（`dspy.Assert`/`dspy.Refine`）。
- **沙箱评测框架**：UK AISI `Inspect AI`、`Harbor`（隔离容器 + 确定性评分器）。
- **防刷分与低成本**：`RaR`（原子 `Essential/Important/Pitfall` Rubric，`+31%` HealthBench）、`RHB`（环境硬隔离砍掉 `87.7%` 刷分）、`BVM/MRI`（置信边际预警裁判作弊）、`VeriHarness`（分歧驱动主动核验）。

本项目落地：**把语义提取与评分判决彻底拆分**。廉价 VLM 只输出二元原子检查项，最终打分与裁决全部由 [spec/verifier.ca](spec/verifier.ca) 编译经 Z3 `QF_LIA` 全 `2^32` 整数域证明并 `--emit-ts` 零 FFI 导出的 [src/generated/cairn_verified.ts](src/generated/cairn_verified.ts) 执行（Node 22 原生直载，零编译依赖）：

- **首跑实证抓出的真漏洞**：Z3 `QF_LIA` 直接给出反例 `e.essential_missing = -1` 绕过 `> 0` 与 `== 0` 分支误判 `Pass`；改为 fail-closed `!= 0` 后重新验证 **`81,536` 组机器码用例通过**，`cairnc proof verify` 返回 `VALID`（`ir=ba808a20be82`）。
- **零成本短回路 + 蜜罐校准**：[src/verifier.mjs](src/verifier.mjs) 在 `L0`/持久化/证据接地/蜜罐失败时 `0` 次裁判调用直接拒分，内置 `npm run calibrate` 7 项对抗校准集。
