[English](finshield.md) · **简体中文**

# FinShield 与 fintetherd

[FinShield](https://github.com/finogeeks/finsafe) 是电脑上一个免费的 AI 工具安全护卫。它利用操作系统自带的沙箱机制（macOS 上的 Seatbelt；Linux 上的 bubblewrap、Landlock 和 cgroups），限制工具可以使用哪些文件、程序和网络连接。它是另一个产品。可选，强烈推荐。

**为什么要和 FinTether 一起用？**FinTether 决定智能体可以在设备上调用*哪些*命令：也就是 `access.toml` 中的条目。它不限制命令*如何*运行。工作区条目的 `in` 只是起始目录，命令可以访问你的用户账户能访问的任何内容。能限制这些命令的是 FinShield。

| | 只有 `access.toml` | 使用 FinShield |
|---|---|---|
| 智能体可以调用哪些命令 | 只有已列出的条目 | 只有已列出的条目 |
| 命令能访问到哪里 | 你的用户账户能访问的任何地方 | FinShield 策略允许的范围 |
| 命令的网络访问 | 不限制 | 按 FinShield 策略 |

**当前 `main` 上的状态：**`fintetherd connect` 还不会让 `access.toml` 中的条目通过 FinShield 运行。在支持之前，请让条目保持精简（能用命名命令就不用工作区，工作区文件夹只选你愿意开放的）。你现在就可以按下面的步骤在设备上安装并检查 FinShield。

## 1. 获取 FinShield

### 方式 A：FinTether 测试所用的版本（Linux x86_64、macOS arm64）

在本仓库副本中运行：

```sh
# 需要 curl 和 zstd（macOS：brew install zstd；Debian/Ubuntu：sudo apt-get install zstd）
FINSAFE_INSTALL_DIR="$HOME/.local/finshield" bash scripts/install-finsafe.sh
```

脚本会下载 `scripts/finsafe-release.env` 中固定的版本，校验 SHA-256，并把 `finsafe` 及其辅助程序复制到该文件夹，最后打印 `finsafe` 的路径。

### 方式 B：最新版本

1. 从 [FinShield Releases](https://github.com/finogeeks/finsafe/releases/latest) 下载 `finshield-<版本>-macos-arm64.tar.zst` 或 `finshield-<版本>-linux-x64.tar.zst`，以及 `SHA256SUMS`，并校验。
2. 用支持 Zstandard 的工具解压（`tar --zstd -xf …`，或先 `zstd -d` 再 `tar -xf`）。
3. 整个文件夹要放在一起。在 Linux 上，`finsafe-helper`、`finsafe-supervisor` 和 `finsafe-landlock-shim` 必须与 `finsafe` 放在同一目录。
4. macOS：如果 Gatekeeper 拦截 `finsafe`，打开**系统设置 → 隐私与安全性**，选择**仍要打开**；只对已经校验过校验和的文件这样做。

FinShield 官方指南：[FinShield 快速开始](https://finshield.finogeeks.club/en/getting-started/install.html)。

## 2. 检查 FinShield 在这台电脑上能否正常工作

```sh
FINSAFE="$HOME/.local/finshield/finsafe"
"$FINSAFE" --version
"$FINSAFE" probe
"$FINSAFE" doctor
```

`doctor` 必须报告 **0 errors**，并请逐条阅读警告。在 Linux 上，FinShield 依赖 bubblewrap（`sudo apt-get install bubblewrap`）、cgroup v2 和内核支持；按 `doctor` 的建议处理。有些容器和精简虚拟机无法提供这些条件。

## 需要了解的限制

- FinShield 是有力的加固，但不是绝对保证。在 macOS 上，对之后新建文件的拒绝规则以及长时间运行的隔离尚未完全验证。请保持文件夹范围窄、条目数量少。

## 故障排查

| 你看到 | 解决 |
|---|---|
| `install-finsafe: zstd required` | 安装 `zstd` |
| `doctor` 报告错误 | 按它的建议处理（Linux：bubblewrap、cgroup v2、辅助程序是否齐全） |
| macOS 提示无法打开 “finsafe” | 在**系统设置 → 隐私与安全性 → 仍要打开**中放行 |
