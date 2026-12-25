# `@thinkseek/mobile-sandbox`

面向 AI Agent 与端到端自动化测试的 **零依赖 Android + iOS 沙箱运行时**：保留 `EmulatorController` HTTP/2 gRPC 极速抓帧与 QCOW2 CoW 秒级克隆，补齐 **UI 树 + 视觉双模感知**、**真实测试账号/OTP/Persona 生命周期**、**macOS iOS Simulator + `simslim` 安全瘦身** 以及 **标准 stdio MCP Server**。

```mermaid
flowchart LR
  Agent["AI Agent / IDE (Claude Code, Codex, Cursor)"] -->|"stdio JSON-RPC 2.0"| MCP["src/mcp_server.mjs"]
  Agent -->|"HTTP / MJPEG"| GW["src/gateway.mjs (127.0.0.1:8796)"]
  MCP --> GW
  GW -->|"HTTP/2 gRPC (2ms wake, 17 FPS MTTCG-2)"| Emu["Android KVM / Docker / Redroid"]
  GW -->|"UIAutomator XML + element_id"| Perc["src/hybrid_perception.mjs"]
  GW -->|"SMS OTP / Locale / TZ / GPS"| DrvA["src/driver_android.mjs"]
  DrvA --> Vault["src/vault.mjs (0600 local only)"]
  CLI["src/cli.mjs"] --> DrvI["src/driver_ios.mjs (macOS simctl + simslim)"]
```

## 快速开始

### 1. 环境自检（零安装）

```bash
node src/cli.mjs doctor
npm run calibrate                       # 8 项纯 JS 判决核不变量单测
node src/cli.mjs honeypots --count 40   # 40 场景 8 大类真实 Chrome+SQLite 基准（支持扩展至 80/120+）
npm run eval:export                     # 导出 40 场景 120 条不透明盲测分片 prompt 与截图
npm test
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

提供 10 个标准工具：`mobile_screenshot`、`mobile_tap`、`mobile_swipe`、`mobile_type`、`mobile_launch`、`mobile_sms_send`、`mobile_sms_inbox`、`mobile_snapshot`、`mobile_persona`、`mobile_run_task`。

## 真实测试账号与状态管理

| 能力 | 命令示例 | 说明 |
| --- | --- | --- |
| **本地测试账号库** | `MOBILE_SANDBOX_ACCOUNT_PASSWORD=... node src/cli.mjs vault set demo --app pkg --user tester --phone 13800138000 --snapshot logged_in` | 严格 `0600` 写入 `.gitignore` 的 `vault.json`，列表输出自动掩码 |
| **OTP 短信注入/读取** | `node src/cli.mjs sms send --from 10690001 --text "OTP 482910"` / `sms inbox` | 走 `adb emu sms send` 与 `content://sms/inbox`，仅用于授权测试应用 |
| **设备画像** | `node src/cli.mjs persona --tz Asia/Shanghai --locale zh-CN --lat 31.23 --lon 121.47` | 设置时区、语言与 GPS 坐标 |
| **快照固化/恢复** | `node src/cli.mjs snapshot save logged_in` / `snapshot load logged_in` | 把注册登录后的真实状态存为可瞬时回滚快照 |
| **双模视觉执行** | `node src/cli.mjs agent --goal "打开设置并查看系统版本" --perception hybrid` | 同步喂 gRPC 截图 + 编号 UI 节点表，支持 `element_id` 接地 |
| **iOS Simulator 瘦身** | `./scripts/ios-simslim.sh <UDID> --dry-run`（仅 Apple Silicon macOS） | 默认白名单保留 `securityd`/`apsd`/`pasteboardd`/`nsurlsessiond`/`cookied`，瘦身后登录态与推送不坏 |

## 安全边界

- **本地访问加固**：默认仅绑定 `127.0.0.1`；校验 `Host`/`Origin`/`Sec-Fetch-Site`（`403`）、拦截 `text/plain` 简单跨域 POST（`415`）、APK 安装路径强制 `realpath` 目录监狱、支持可选 `MOBILE_SANDBOX_TOKEN`（`timingSafeEqual`）。
- **人工接管硬熔断**：`vision_agent.mjs` 遇到 CAPTCHA、滑块、人机校验、支付确认或真实密码自动转为 `need_human`，绝不绕过反爬或风控。
- **零秘密入仓**：`vault.json`、`*.avd/`、`*.qcow2`、`*.apk`、`*.jks`、`.env` 全部默认 `.gitignore`。

竞品对照详情见 [BENCHMARK.md](BENCHMARK.md)。
