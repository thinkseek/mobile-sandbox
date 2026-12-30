# Quickstart: 团队共享接入 & 外部独立自部署

`@thinkseek/mobile-sandbox` 零 npm 依赖（仅需 Node.js `>= 22.18`），支持两种开箱方式：

---

## 方式一：团队远程接入已有 5 平台机池（1 分钟上手）

当你已有宿主机运行 `mobile-sandbox serve`（并配好管理员或个人 API Token），同事或外部 AI Agent **无需安装任何 VM / QEMU / Android SDK**，只需连上地址即可直接使用。

### 1. 宿主机开启多用户 Token 与允许域名（运维侧一次性配置）

```bash
# 多用户模式：每个用户绑定独立身份，防冒名抢占或强行释放他人租约
export MOBILE_SANDBOX_TOKEN="<admin-master-token>"
export MOBILE_SANDBOX_USERS_JSON='{"alice":"<alice-token>","bob":"<bob-token>"}'
# 仅在启用 Token 鉴权时放行指定局域网/反代域名（默认仅允许 127.0.0.1 / localhost）
export MOBILE_SANDBOX_ALLOWED_HOSTS="sandbox.example.internal,100.64.0.10"

mobile-sandbox serve --host 127.0.0.1 --port 8796
```

> 建议把 `:8796` 放在内网 TLS 反向代理（Caddy / Nginx / Tailscale）后面；无反向代理时也可直接用 SSH 端口转发 `ssh -L 8796:127.0.0.1:8796 <host>`，客户端继续连 `http://127.0.0.1:8796`。

### 2. 浏览器看实时占用看板（Web Console）

打开 `http://<host>:8796/ui`（或通过 SSH 转发后打开 `http://127.0.0.1:8796/ui`）：
- 实时查看全部 5 平台槽位的在线状态、瞬时 CPU%、内存、当前租约持有者与剩余租期；
- 在顶部输入自己的 Bearer Token（仅存当前标签页 `sessionStorage`，不进 URL）；
- 支持一键 **Preview**（实时抓屏 + 切换 SoM 标注 + 前台状态）与 **Claim / Release**。

### 3. CLI / MCP 接入（Claude Code / Codex / Cursor / Antigravity）

```bash
export MOBILE_SANDBOX_URL="http://127.0.0.1:8796"
export MOBILE_SANDBOX_TOKEN="<your-token>"

mobile-sandbox vm status
mobile-sandbox vm claim android-a3 --purpose "checkout e2e" --ttl 60
mobile-sandbox vm screenshot android-a3 --som --out /tmp/screen.png
mobile-sandbox vm click android-a3 "Settings" --observe diff
mobile-sandbox vm release android-a3
```

MCP 配置（默认 `core` 仅暴露 3 个 5 平台统一工具 `sandbox_vm_fleet` / `sandbox_vm_control` / `sandbox_vm_batch`）：

```json
{
  "mcpServers": {
    "mobile-sandbox": {
      "command": "mobile-sandbox-mcp",
      "env": {
        "MOBILE_SANDBOX_URL": "http://127.0.0.1:8796",
        "MOBILE_SANDBOX_TOKEN": "<your-token>",
        "MOBILE_SANDBOX_MCP_PROFILE": "core"
      }
    }
  }
}
```

---

## 方式二：在自己的机器上独立自部署（5 分钟上手）

```bash
git clone https://github.com/thinkseek/mobile-sandbox.git
cd mobile-sandbox
ln -sf "$(pwd)/src/cli.mjs" ~/.local/bin/mobile-sandbox
ln -sf "$(pwd)/src/mcp_server.mjs" ~/.local/bin/mobile-sandbox-mcp

# 1. 自动探测本机 KVM / ADB / QEMU 并生成干净的本机 fleet.json（零内网硬编码）
mobile-sandbox init

# 2. 检查本机硬件与工具链就绪度
export MOBILE_SANDBOX_FLEET_CONFIG="${HOME}/.mobile-sandbox/fleet.json"
mobile-sandbox doctor

# 3. 启动热池网关与 /ui 看板
mobile-sandbox serve --host 127.0.0.1 --port 8796
```

### 平台支持与合规分级

| 平台 | 外部通用自部署状态 | 前置依赖与合规说明 |
|---|---|---|
| **Android 15/16 KVM** | **开箱即用** | Linux `/dev/kvm` + Android SDK `emulator` / `adb` |
| **Linux x86_64 桌面 / ARM64** | **开箱即用** | Linux `/dev/kvm` + QEMU + `scripts/vm/linux-ui.py`（ARM64 可无 KVM TCG） |
| **Windows 11 24H2 KVM** | **开箱即用** | Linux `/dev/kvm` + QEMU + OVMF 2022.11+ + `swtpm` + 自备合法 Win11 ISO |
| **iOS (macOS 宿主原生)** | **开箱即用** | Apple 硬件 macOS + Xcode `xcrun simctl`（见 `src/driver_ios.mjs`） |
| **iOS / macOS on Linux (`x86Sim`)** | **可选外部适配器** | 需自行安装 `x86Sim` 与对应 runtime；受 Apple 软件许可条款约束，本仓库**不分发**任何 Apple 固件或 `x86Sim` 二进制 |
