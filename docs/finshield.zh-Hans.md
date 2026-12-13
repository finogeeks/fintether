[English](finshield.md) · **简体中文**

# FinShield 与 fintetherd

[FinShield](https://github.com/finogeeks/finsafe) 是电脑上一个免费的 AI 工具安全护卫。它利用操作系统自带的沙箱机制（macOS 上的 Seatbelt；Linux 上的 bubblewrap、Landlock 和 cgroups），限制工具可以使用哪些文件、程序和网络连接。它是另一个产品。可选，强烈推荐。

**为什么要和 FinTether 一起用？**FinTether 决定智能体可以在设备上调用*哪些*命令：也就是 `access.toml` 中的条目。它本身不限制命令*如何*运行。工作区条目的 `in` 只是起始目录，命令可以访问你的用户账户能访问的任何内容，包括 `access.toml` 和设备自己的令牌。限制这些命令的是 FinShield。

| | 只有 `access.toml` | 使用 FinShield |
|---|---|---|
| 智能体可以调用哪些命令 | 只有已列出的条目 | 只有已列出的条目 |
| 命令可以写入哪里 | 你的用户账户能写入的任何地方 | 条目的 `in` 文件夹和 `write` 文件夹 |
| 命令可以读取什么 | 你的用户账户能读取的任何内容 | 系统文件夹、条目的文件夹；在 Linux 上还包括这些文件夹所在的顶层目录树的其余部分。设备数据目录始终读不到 |
| 命令的网络访问 | 不限制 | 关闭，除非条目设置了 `network = true` |
| 设备的令牌、密钥和允许清单 | 工作区命令可以读写 | 接触不到 |

**状态：**`fintetherd connect --execution-backend finsafe` 会让命名命令和工作区条目经由 FinShield 运行。已在 Linux x86_64 上用 FinShield 0.11.48（固定版本）和 0.11.90 测试。尚未在 macOS 上运行过；在 macOS 上，如果启动测试发现命令仍能进入数据目录，`connect` 会拒绝启动。不带这个参数时，命令不受限制，`connect` 会说明这一点。计算机使用条目不经由 FinShield 运行。受限进程能否截屏并发送输入尚未测试。带这个参数时，这类调用返回 `confinement_failed`，并且不会启动程序。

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

在 FinTether 测试所用的 Linux 机器（Ubuntu）上，FinShield 还需要下面三项才能启动命令。你的发行版可能已经具备其中一部分。

```sh
# 1. 两个辅助程序以 root 身份运行。
sudo chown root:root "$HOME/.local/finshield/finsafe-helper" "$HOME/.local/finshield/finsafe-supervisor"
sudo chmod 4755 "$HOME/.local/finshield/finsafe-helper" "$HOME/.local/finshield/finsafe-supervisor"

# 2. 一个你的账户可以管理的控制组。重启后它会消失；请在开机时重新执行。
bash scripts/prepare-linux-cgroup-finsafe.sh

# 3. 在 `fintetherd` 启动时的环境里告诉 FinShield 这个控制组的位置。
export FINSAFE_HELPER_ALLOWED_CGROUP_ROOT=/sys/fs/cgroup/finsafe.slice
```

`finsafe` 本身必须仍归你的账户所有，不能是符号链接，也不能被其他用户写入。否则 `fintetherd` 会拒绝使用它。

## 3. 用 FinShield 运行 `fintetherd`

```sh
fintetherd connect --data-dir ~/.fintether \
  --execution-backend finsafe --finsafe-bin "$HOME/.local/finshield/finsafe"
```

通过环境变量 `FINTETHER_EXECUTION_BACKEND=finsafe` 和 `FINSAFE_BIN` 也可以达到同样的效果，适合后台服务。就绪后，`connect` 会打印 `Commands run confined by FinShield <版本>.`。

设备上线之前，`connect` 会经由 FinShield 运行一条测试命令。这条命令尝试读取 `access.toml`，尝试在数据目录里创建文件，在自己的文件夹里写入，并以一个已知的退出码结束。只要有一次尝试得逞，或者写入、退出码与预期不符，`connect` 就会以 `FinShield could not confine a test command, so this device will not start` 停止。它不会退回到不受限制的命令。

在 `access.toml` 里，每个条目可以放宽默认值：

```toml
[[allow]]
name = "app_workspace"
description = "Build, test and edit my app"
shell = true
in = ["~/code/app"]
network = true                 # 默认：没有网络
read = ["~/reference-data"]    # 命令可以额外读取的文件夹
write = ["~/.cache/app-build"] # 命令可以额外读写的文件夹
env = ["CARGO_HOME"]           # 额外传给命令的环境变量
```

修改之后，运行 `fintetherd approve-access`（[Standard 路径 § 设备](standard-path.zh-Hans.md#3-设备)）。

智能体可以看到结果：`list_devices` 里的每个工具都带有 `confined: true` 和它的 `network` 设置。设备的审计日志（`<数据目录>/standard-audit/events.jsonl`）在启动时和每次调用时都会记录限制方式和 FinShield 版本。

## 需要了解的限制

- FinShield 是有力的加固，但不是绝对保证。请保持文件夹范围窄、条目数量少。
- **这条路径尚未在 macOS 上验证。**FinTether 针对 `access.toml` 条目的 FinShield 测试在 Linux 上运行。此前在 macOS 上的探测发现，拒绝规则不覆盖之后新建的文件，部分系统文件仍可读取。
- **在 Linux 上，可读范围比可写范围大。**受限制的命令可以读取可写文件夹所在的顶层目录树。当 `in = ["~/code/app"]` 时，这就是 `/home` 的其余部分，但不包括设备数据目录，也不包括 FinShield 自己隐藏的凭据文件夹（`~/.ssh`、`~/.aws`、`~/.gnupg`、`~/.kube`、`~/.config/gh`、`~/.netrc`、Docker 和浏览器配置等）。如果这一点对你重要，请把工作区放在单独的顶层文件夹里，例如 `/srv/app`。
- **工作区顶层的 `.env` 文件会被隐藏。**FinShield 会对命令隐藏每个可写文件夹顶层的 `.env`、`.env.local` 和 `.env.production`。子文件夹里的同名文件仍可读取。为此，它会把缺少的文件创建为空文件，并在命令运行期间更改文件夹的权限；之后 `fintetherd` 会删除这些空文件并恢复权限。
- **使用同一文件夹的两个条目共享它。**条目之间、调用之间没有隔离。
- **环境变量的值会出现在进程列表里。**在 FinShield 之下，命令得到的变量是作为 `/usr/bin/env` 的参数传入的。在多人使用的电脑上，不要把机密列入 `env`。
- **对文件夹的要求。**`in` 或 `write` 里的文件夹必须存在，不能是 `/`，也不能位于设备数据目录之内。违反要求的调用会被拒绝，返回 `confinement_failed`。
- **没有设置资源上限。**内存、进程数和 CPU 都不设上限；条目的 `timeout` 是唯一的限制。

## 故障排查

| 你看到 | 解决 |
|---|---|
| `install-finsafe: zstd required` | 安装 `zstd` |
| `doctor` 报告错误 | 按它的建议处理（Linux：bubblewrap、cgroup v2、辅助程序是否齐全） |
| `connect` 提示 `owner execution backend unavailable; no fallback` | 找不到 `finsafe`，或它早于 0.11.19、是符号链接、可被其他用户写入。用 `--finsafe-bin` 传入真实路径 |
| `FinShield could not confine a test command, so this device will not start` | 阅读它后面打印的原因。在 Linux 上通常是第 2 节里三个步骤之一 |
| 智能体得到 `confinement_failed` | 设备日志会说明原因，例如 `in` 里的某个文件夹已经不存在 |
| 智能体得到 `access_file_changed` | `access.toml` 被改过。检查后运行 `fintetherd approve-access` |
| macOS 提示无法打开 “finsafe” | 在**系统设置 → 隐私与安全性 → 仍要打开**中放行 |
