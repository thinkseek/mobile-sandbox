# Quickstart

`@thinkseek/mobile-sandbox` 零 npm 依赖（仅需 Node.js `>= 22.18`），全部服务默认仅绑定本机 `127.0.0.1`，装上即可直接使用。

---

## 一、本机 3 步启动

```bash
git clone https://github.com/thinkseek/mobile-sandbox.git
cd mobile-sandbox
ln -sf "$(pwd)/src/cli.mjs" ~/.local/bin/mobile-sandbox
ln -sf "$(pwd)/src/mcp_server.mjs" ~/.local/bin/mobile-sandbox-mcp

# 1. 自动探测本机 KVM / ADB / QEMU，生成干净的本机 fleet.json
mobile-sandbox init

# 2. 启动本地热池网关与实时 Web 看板（http://127.0.0.1:8796/ui）
mobile-sandbox serve
```

启动后立即可用：
- **实时看板**：浏览器打开 `http://127.0.0.1:8796/ui`，查看各平台槽位状态、CPU/内存、占用情况、一键 Claim/Release 与实时抓屏（含 SoM 标注）。
- **语义 CLI**：
  ```bash
  mobile-sandbox vm status
  mobile-sandbox vm claim android-a3 --by my-agent --purpose "e2e"
  mobile-sandbox vm screenshot android-a3 --som --out /tmp/screen.png
  mobile-sandbox vm click android-a3 "Settings" --observe diff
  mobile-sandbox vm release android-a3 --by my-agent
  ```
- **MCP 接入（Claude Code / Codex / Cursor / Antigravity，默认 `core` 3 工具）**：
  ```json
  {
    "mcpServers": {
      "mobile-sandbox": {
        "command": "mobile-sandbox-mcp",
        "env": {
          "MOBILE_SANDBOX_MCP_PROFILE": "core"
        }
      }
    }
  }
  ```

---

## 二、多人共用同一台主机

多人在同一台主机或通过 SSH 端口转发（`ssh -L 8796:127.0.0.1:8796 <host>`）共用机池时，按同样方式访问 `http://127.0.0.1:8796/ui` 或执行 CLI 即可；占用槽位时通过 `--by <你的名字>`（或在 `/ui` 顶栏填名字）做原子锁防撞车。

---

## 三、平台自部署支持与合规说明

| 平台 | 开箱自部署状态 | 前置依赖与说明 |
|---|---|---|
| **Android 15/16 KVM** | **开箱即用** | Linux `/dev/kvm` + Android SDK `emulator` / `adb` |
| **Linux x86_64 桌面 / ARM64** | **开箱即用** | Linux `/dev/kvm` + QEMU + `scripts/vm/linux-ui.py`（ARM64 可无 KVM TCG） |
| **Windows 11 24H2 KVM** | **开箱即用** | Linux `/dev/kvm` + QEMU + OVMF 2022.11+ + `swtpm` + 自备合法 Win11 ISO |
| **iOS (macOS 原生)** | **开箱即用** | Apple 硬件 macOS + Xcode `xcrun simctl` |
| **iOS / macOS on Linux (`x86Sim`)** | **可选外部适配器** | 需用户自行安装 `x86Sim` 与 runtime；受 Apple 许可条款约束，本仓库不分发 Apple 固件或 `x86Sim` 二进制 |
