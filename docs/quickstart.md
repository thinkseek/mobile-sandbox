# Quickstart

`@thinkseek/mobile-sandbox` 提供 **5.0 MiB 纯 Rust 单文件静态二进制**（零 Node/V8 依赖，1.0 ms CLI 冷启动、7.3 MiB 网关内存、0.00% 空闲 CPU）以及完整的零 npm 依赖 Node 22 ESM 库导出；全部服务默认仅绑定本机 `127.0.0.1`，装上即可直接使用。

---

## 一、本机 3 步启动（推荐纯 Rust 单二进制）

### 方式 A：下载预编译二进制（Linux `x86_64`）

```bash
curl -fsSL https://github.com/thinkseek/mobile-sandbox/releases/download/v0.3.0/mobile-sandbox-v0.3.0-linux-x86_64 -o ~/.local/bin/mobile-sandbox
chmod +x ~/.local/bin/mobile-sandbox
ln -sf ~/.local/bin/mobile-sandbox ~/.local/bin/mobile-sandbox-mcp
mobile-sandbox --version   # 0.3.0
```

### 方式 B：源码编译 Rust 二进制（或使用 Node `>= 22.18` 软链）

```bash
git clone https://github.com/thinkseek/mobile-sandbox.git
cd mobile-sandbox

# 纯 Rust 单二进制（推荐）
cargo build --release --manifest-path rust/Cargo.toml
install -m 0755 rust/target/release/mobile-sandbox ~/.local/bin/mobile-sandbox
ln -sf ~/.local/bin/mobile-sandbox ~/.local/bin/mobile-sandbox-mcp

# （可选）Node 22 ESM 软链方式
# ln -sf "$(pwd)/src/cli.mjs" ~/.local/bin/mobile-sandbox-node
```

### 初始化并启动热池网关

```bash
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
  mobile-sandbox vm screenshot android-a3 --som --out ./screen.png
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
| **Android 15/16 KVM** | **开箱即用** | Linux `/dev/kvm` + Android SDK `emulator` / `adb`（内置自动推送 `ms-ui-daemon.jar`） |
| **Linux x86_64 桌面 / ARM64** | **开箱即用** | Linux `/dev/kvm` + QEMU + `scripts/vm/linux-ui.py`（ARM64 可无 KVM TCG） |
| **Windows 11 24H2 KVM** | **开箱即用** | Linux `/dev/kvm` + QEMU + OVMF 2022.11+ + `swtpm` + 自备合法 Win11 ISO |
| **iOS (macOS 原生)** | **开箱即用** | Apple 硬件 macOS + Xcode `xcrun simctl` |
| **iOS / macOS on Linux (`x86Sim`)** | **可选外部适配器** | 需用户自行安装 `x86Sim` 与 runtime；受 Apple 许可条款约束，本仓库不分发 Apple 固件或 `x86Sim` 二进制 |
