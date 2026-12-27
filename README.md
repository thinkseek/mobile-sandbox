# `@thinkseek/mobile-sandbox`

面向 AI Agent 与端到端自动化测试的 **最小可运行 Android + iOS 沙箱基础设施（零 npm 依赖，Node >= 22.18）**：保留 `EmulatorController` HTTP/2 gRPC 极速抓帧与 QCOW2 CoW 秒级克隆，内置 **Cairn 形式化验证内核**（Z3 `2^32` 证明的 VM 生命周期状态机、人机接管安全闸与防刷分判决核，原生导入零构建 TypeScript）、**标准 stdio MCP Server（11 工具含 `mobile_verify`）** 以及 **真机 Android 端到端验活套件**。

```mermaid
flowchart LR
  Agent["AI Agent / IDE (Claude Code, Codex, Cursor)"] -->|"stdio JSON-RPC 2.0 (11 tools)"| MCP["src/mcp_server.mjs"]
  Agent -->|"HTTP / MJPEG / /verify"| GW["src/gateway.mjs (127.0.0.1:8796)"]
  MCP --> GW
  Spec["spec/sandbox_kernel.ca"] -->|"cairnc Z3 2^32 + 34,272 native cases"| Kernel["src/generated/cairn_verified.ts"]
  Kernel -->|"VM FSM · Action Guard · Verifier · Loop"| GW
  GW -->|"HTTP/2 gRPC (7ms wake, 17 FPS MTTCG-2)"| Emu["Android KVM / Docker / Redroid"]
  GW -->|"dumpsys · getprop · SMS · SQLite diff"| Ev["src/evidence_collector.mjs"]
  GW -->|"SMS OTP / Locale / TZ / GPS"| DrvA["src/driver_android.mjs"]
  DrvA --> Vault["src/vault.mjs (0600 local only)"]
```

## 快速开始

### 1. 环境自检与全量验收（零安装）

```bash
node src/cli.mjs doctor
npm run cairn:verify    # 零外部依赖校验 spec/sandbox_kernel.ca -> cairn_verified.ts SHA-256 链
npm run calibrate       # 8 项 Cairn 内核判决不变量校验
npm test                # 18 项单元与集成测试（含 ARM64 探测、UI 回退、Cairn 四内核与闭环回归）
npm run e2e:android     # 10 项真机 Android 闭环验活（stdio MCP -> gRPC/Settings/Persona/SMS OTP -> Cairn 自纠错/熔断/接管闭环）
npm run eval:export     # 导出 benchmarks/ 40 场景 8 大类不透明盲测分片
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

提供 11 个标准工具：`mobile_screenshot`、`mobile_tap`、`mobile_swipe`、`mobile_type`、`mobile_launch`、`mobile_sms_send`、`mobile_sms_inbox`、`mobile_snapshot`、`mobile_persona`、`mobile_run_task`、`mobile_verify`。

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

当前 GitHub OAuth 凭据缺 `workflow` scope 时，仓库保留即拷即用的工作流模板 [docs/ci-workflow.template.yml](docs/ci-workflow.template.yml)。补齐权限后两行即可启用：

```bash
mkdir -p .github/workflows && cp docs/ci-workflow.template.yml .github/workflows/ci.yml
# 随后将 ".github/workflows/ci.yml" 加入 docs/feature-map/registry.json 并提交推送
```

## 安全边界

- **本地访问加固**：默认仅绑定 `127.0.0.1`；校验 `Host`/`Origin`/`Sec-Fetch-Site`（`403`）、拦截 `text/plain` 简单跨域 POST（`415`）、APK 安装路径强制 `realpath` 目录监狱、支持可选 `MOBILE_SANDBOX_TOKEN`（`timingSafeEqual`）。
- **人工接管硬熔断**：`vision_agent.mjs` 遇到 CAPTCHA、滑块、人机校验、支付确认或真实密码自动转为 `need_human`，绝不绕过反爬或风控。
- **零秘密入仓**：`vault.json`、`*.avd/`、`*.qcow2`、`*.apk`、`*.jks`、`.env` 全部默认 `.gitignore`。

竞品对照详情见 [BENCHMARK.md](BENCHMARK.md)。
