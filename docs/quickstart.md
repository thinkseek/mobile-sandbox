# Quickstart: 零 Token 开箱即用

`@thinkseek/mobile-sandbox` 零 npm 依赖（仅需 Node.js `>= 22.18`）。**默认全程免 Token、零账号配置**——谁装在自己的机器上，3 条命令直接启动；本机仅绑 `127.0.0.1`，天然免鉴权、安全无感。

---

## 一、在自己机器上直接用（默认免 Token · 3 条命令）

```bash
git clone https://github.com/thinkseek/mobile-sandbox.git
cd mobile-sandbox
ln -sf "$(pwd)/src/cli.mjs" ~/.local/bin/mobile-sandbox
ln -sf "$(pwd)/src/mcp_server.mjs" ~/.local/bin/mobile-sandbox-mcp

# 1. 自动探测本机 KVM / ADB / QEMU，生成干净的本机 fleet.json
mobile-sandbox init

# 2. 启动本地热池网关与实时 Web 看板（默认 127.0.0.1:8796，免 Token）
mobile-sandbox serve
```

启动后立即可用：
- **浏览器实时看板**：直接打开 `http://127.0.0.1:8796/ui` 查看各平台槽位、CPU/内存、租约占用与实时截屏预览。
- **CLI 控制**：
  ```bash
  mobile-sandbox vm status
  mobile-sandbox vm claim android-a3 --by my-agent --purpose "e2e"
  mobile-sandbox vm screenshot android-a3 --som --out /tmp/screen.png
  mobile-sandbox vm click android-a3 "Settings" --observe diff
  mobile-sandbox vm release android-a3 --by my-agent
  ```
- **MCP 接入（Claude Code / Codex / Cursor / Antigravity，默认 `core` 3 工具，免 Token）**：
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

## 二、内网/SSH 免 Token 共享给同事

如果多人在同一台主机或通过 SSH 端口转发（`ssh -L 8796:127.0.0.1:8796 <host>`）共用一台机池，**依然不需要任何 Token**：
- 本机/SSH 隧道转发后仍走 `127.0.0.1:8796`，打开 `http://127.0.0.1:8796/ui` 或直接跑 `mobile-sandbox vm status` 即可；
- 多人协作只需在 `claim` 时填自己的名字（`--by alice` 或在 `/ui` 顶栏填昵称），防互相踩机。

---

## 三、平台自部署支持与合规说明

| 平台 | 开箱自部署状态 | 前置依赖与说明 |
|---|---|---|
| **Android 15/16 KVM** | **开箱即用** | Linux `/dev/kvm` + Android SDK `emulator` / `adb` |
| **Linux x86_64 桌面 / ARM64** | **开箱即用** | Linux `/dev/kvm` + QEMU + `scripts/vm/linux-ui.py`（ARM64 可无 KVM TCG） |
| **Windows 11 24H2 KVM** | **开箱即用** | Linux `/dev/kvm` + QEMU + OVMF 2022.11+ + `swtpm` + 自备合法 Win11 ISO |
| **iOS (macOS 原生)** | **开箱即用** | Apple 硬件 macOS + Xcode `xcrun simctl` |
| **iOS / macOS on Linux (`x86Sim`)** | **可选外部适配器** | 需用户自行安装 `x86Sim` 与 runtime；受 Apple 许可条款约束，本仓库不分发 Apple 固件或 `x86Sim` 二进制 |

---

## 四、（可选）仅当你自己需要公网/反代暴露时才配 Token

本机和 SSH 隧道使用**完全不需要**配置下面任何变量。仅当你自行将 `:8796` 挂到局域网 IP 或公网反向代理时，按需开启：

```bash
export MOBILE_SANDBOX_TOKEN="<admin-token>"
export MOBILE_SANDBOX_USERS_JSON='{"alice":"<alice-token>","bob":"<bob-token>"}'
export MOBILE_SANDBOX_ALLOWED_HOSTS="sandbox.example.internal"
mobile-sandbox serve
```
