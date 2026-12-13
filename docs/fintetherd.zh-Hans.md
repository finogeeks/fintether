[English](fintetherd.md) · **简体中文**

# fintetherd 使用指南（设备守护进程）

`fintetherd` 运行在你希望智能体使用其文件和工具的电脑上。它保存允许清单（`access.toml`），并主动**向外**连接你的网关，所以设备上不需要开放任何端口。智能体只能运行你列出的条目。

**支持的设备：**macOS 和 Linux。Windows 暂不属于 Standard。

## 1. 获取 `fintetherd`

从 **Standard v0.3.0** 安装（macOS arm64 或 Linux x64）：

```sh
VER=0.3.0
curl -fsSL "https://raw.githubusercontent.com/finogeeks/fintether/v${VER}/install.sh" | env FINTETHER_VERSION="${VER}" sh
```

安装程序会用同一标签下的 `SHA256SUMS` 校验压缩包。若要从源码构建：[从源码构建](build-from-source.zh-Hans.md)。

## 2. 选择数据目录

`fintetherd` 把身份、绑定信息和 `access.toml` 保存在一个私有的**数据目录**中。每条命令和后台服务都使用同一个文件夹：

```sh
mkdir -p -m 700 ~/.fintether
```

始终传入 `--data-dir`。不传的话，`fintetherd` 会使用你当前所在文件夹下的 `./fintetherd-data`。

| 文件 | 是什么 | 需要备份吗 |
|---|---|---|
| `device.key` | 设备的私有身份密钥 | 需要，私下保存 |
| `pairing.json` | 这台设备绑定到哪个网关和智能体，以及它的设备令牌 | 需要，私下保存 |
| `access.toml` | 你的允许清单（权限 `0600`） | 需要 |

## 3. 安装：绑定到智能体并写入 `access.toml`

你需要网关地址和一个代码：智能体登录页面上的**登录码**（智能体的第一台设备），或智能体签发的**绑定码**（之后的任何设备）。在真实终端中（SSH 可以）运行：

```sh
fintetherd install --data-dir ~/.fintether
# 或：fintetherd install --data-dir ~/.fintether --name "办公室 Mac"
```

| 提示 | 输入什么 |
|---|---|
| `Gateway address:` | 网关来源，必须完全一致，例如 `https://gw.example.com:8788` |
| `Name this device [hostname]:` | 显示名称（在 `list_devices` 中为 `display_name`）。按 Enter 接受建议的主机名。或在命令行使用 `--name`（非 TTY 时必须提供）。 |
| `Binding or sign-in code:` | 代码（输入时不显示） |
| `Access: 1 workspace, 2 named commands, 3 both:` | 你的选择 |
| 工作区：名称、说明、文件夹、时限 | 例如 `app_workspace`、`Build and test my app`、`~/code/app`，按 Enter 使用 `30m` |
| 命名命令：名称、说明、argv、起始目录、时限、占位符 | 例如 `build_app`、`Build my app`、`make,build`、`~/code/app` |
| `Continue with this workspace? [y/N]:` | 选择了工作区时显示一次，前面有这条警告：`in` 是起始目录，不是隔离墙；命令仍然可以访问这个用户账户能够访问的任何内容；FinShield 是另一个产品，它可以限制命令 |
| `Bind this device to that agent? [y/N]:` | 只有显示的智能体和 `client_id` 是你的，并且这次登录是你发起的，才输入 `yes` |

你应该看到 `Bound. Allow-list written. Run fintetherd connect to stay available.`

`install` 不接受通过命令行或环境变量传入的代码，需要真实终端，并拒绝已经绑定过的数据目录（`already paired`）。如果智能体已经有设备，这里的登录码会被拒绝；请使用绑定码，或在已绑定的设备上运行 `approve-signin`。

私有或自签名 CA：`FINTETHER_TLS_CA_FILE=/path/to/ca.pem fintetherd install …`。没有跳过校验的选项。

### 修改显示名称

只能在设备上操作（不能在网关上）：

```sh
fintetherd rename --name "实验室 Mac" --data-dir ~/.fintether
```

会立即更新 `device_profile.json`。请重启 `fintetherd connect`，让下一次 hello 把名称同步到网关。`device_id` 不会变。若名称仍是遗留的默认 `device`，`connect` 会提示你运行 `rename`，并照常连接。

## 4. `access.toml`

每条 `[[allow]]` 都是智能体可以在这台设备上调用的一个工具。没有内置工具列表。

```toml
# 命名命令：一条精确的 argv
[[allow]]
name = "build_app"
description = "Build my app"
run = ["make", "build"]
in = "~/code/app"
timeout = "30m"

# 带一个由智能体填写的参数的命名命令
[[allow]]
name = "search_notes"
description = "Search my notes"
run = ["rg", "{query}"]
in = "~/Notes"
args = { query = "text to search for" }

# 工作区：由智能体提供命令行
[[allow]]
name = "app_workspace"
description = "Build, test and edit my app"
shell = true
in = ["~/code/app"]
timeout = "30m"
```

计算机使用是第三种条目。你写下已安装程序的路径，以及它允许的动作（`screenshot`、`click`、`type`、`key`）。智能体调用 `{name}_{action}`，不能自己选择程序，也不能传入 shell 命令。`install` 不会写这种条目；在这里加上，然后运行 `approve-access`。一次调用只执行一个动作，然后停止程序。截屏以图像返回（PNG 或 JPEG，最大 8 MiB）。程序需要图形会话时，把 `DISPLAY` 写进 `env`。这类条目不经由 FinShield 运行。用 [usecomputer](https://github.com/remorses/usecomputer) 或 [open-computer-use](https://github.com/opensymph/open-computer-use) 的安装和调用步骤：[远程计算机使用](computer-use.md)（英文）。

```toml
[[allow]]
name = "desk"
description = "This screen"
program = "/usr/local/bin/usecomputer"
actions = ["screenshot", "click", "type", "key"]
env = ["DISPLAY"]
timeout = "30s"

[allow.argv]
screenshot = ["screenshot", "{output}", "--json"]
click = ["click", "-x", "{x}", "-y", "{y}"]
type = ["type", "{text}"]
key = ["press", "{key}"]
```

- 已列出的条目在被调用时就会运行，你不在时也一样。不在文件里的名字会在设备上被拒绝。计算机使用条目的名字本身不是工具；智能体调用的是 `desk_screenshot` 以及其他 `{name}_{action}`。
- 工作区调用传入 `args.command`（用 `/bin/sh -c` 运行），以及可选的 `args.cwd`，它必须是该条目 `in` 中的某个文件夹。
- 没有 FinShield 时，`in` 是起始目录，不是隔离墙。用 FinShield 启动时，`connect` 会把每条命令限制在条目的文件夹内，并关闭网络，除非条目设置了 `network = true`：[FinShield 与 fintetherd](finshield.zh-Hans.md)。
- 每次运行在自己的 `timeout`（默认 `30m`，最长 `24h`）到达时停止。stdout 和 stderr 流式发给智能体；退出码在最后给出。运行结束时，设备也会停止它启动的所有后台进程。智能体不再等待，或绑定被撤销时，运行也会停止。
- 命令不会继承 `fintetherd` 的环境。它得到一小组基本变量（`PATH`、`HOME`、`LANG` 等），以及条目在 `env` 里列出的名字。
- 当占位符是一个完整的参数时，智能体填入的值不能以 `-` 开头，所以它不会变成你的命令的选项。
- 每次调用都会重新读取这个文件，并且只在它与你批准过的内容一致时才使用。修改之后，运行 `fintetherd approve-access --data-dir ~/.fintether`：它会显示每个条目允许的内容，并要求确认。在此之前，调用会被拒绝，返回 `access_file_changed`。不需要去网关上操作。
- 调用会记录在数据目录的 `standard-audit/events.jsonl` 里：运行了哪个条目、什么时候、怎样结束。计算机使用的记录还有动作和图像长度（`image_bytes`）。不记录命令行、输出和截屏。

所有字段和限制：[Standard 契约中的允许清单文件](standard-contract.zh-Hans.md#允许清单文件)。

## 5. 在后台运行

先在前台试一下：

```sh
fintetherd connect --data-dir ~/.fintether
```

智能体工作期间让它一直运行。网络中断或网关重启后，它会自动重连。它没有运行时，设备显示为 `offline`，调用会立即失败。

### Linux（systemd 用户服务）

`~/.config/systemd/user/fintetherd.service`：

```ini
[Unit]
Description=FinTether device daemon
After=network-online.target

[Service]
ExecStart=%h/.local/bin/fintetherd connect --data-dir %h/.fintether
Restart=on-failure
# Environment=FINTETHER_TLS_CA_FILE=%h/.fintether/ca.pem

[Install]
WantedBy=default.target
```

```sh
systemctl --user daemon-reload
systemctl --user enable --now fintetherd
loginctl enable-linger "$USER"      # 注销后继续运行
journalctl --user -u fintetherd -f
```

### macOS（launchd）

保存为 `~/Library/LaunchAgents/ai.finaios.fintetherd.plist`，把 `YOUR_USER` 和程序路径换成你自己的：

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>ai.finaios.fintetherd</string>
  <key>ProgramArguments</key>
  <array>
    <string>/Users/YOUR_USER/.local/bin/fintetherd</string>
    <string>connect</string>
    <string>--data-dir</string><string>/Users/YOUR_USER/.fintether</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>/Users/YOUR_USER/.fintether/daemon.log</string>
  <key>StandardErrorPath</key><string>/Users/YOUR_USER/.fintether/daemon.err.log</string>
</dict>
</plist>
```

```sh
launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/ai.finaios.fintetherd.plist
launchctl enable "gui/$(id -u)/ai.finaios.fintetherd"
```

使用私有 CA 时，添加一个 `EnvironmentVariables` 字典并设置 `FINTETHER_TLS_CA_FILE`。

## 6. 批准新的登录

当这台设备绑定的智能体再次登录时，它的登录页面会显示一个登录码。在这里批准：

```sh
fintetherd approve-signin --data-dir ~/.fintether
```

它会显示智能体以及它能访问多少台设备，并询问 `Approve this sign-in? [y/N]:`。获批的登录可以访问该智能体的所有设备，各自受本机 `access.toml` 约束。更多内容：[设备、登录与撤销](pairing-and-approvals.zh-Hans.md)。

## 命令

| 命令 | 作用 |
|---|---|
| `fintetherd install [--data-dir PATH] [--name DISPLAY_NAME]` | 把这台设备绑定到一个智能体，并写入 `access.toml` |
| `fintetherd rename --name DISPLAY_NAME [--data-dir PATH]` | 修改本机设备的显示名称 |
| `fintetherd connect [--data-dir PATH] [--execution-backend finsafe --finsafe-bin PATH]` | 连接网关并保持连接。带上 FinShield 选项时，限制每一条命令 |
| `fintetherd approve-access [--data-dir PATH]` | 显示 `access.toml` 允许的内容，并在修改后批准它 |
| `fintetherd approve-signin [--data-dir PATH]` | 为这台设备绑定的智能体批准一次新的登录 |

`install` 除 `--data-dir` 外还可使用 `--name`。`rename` 需要 `--name` 和 `--data-dir`。`approve-access` 与 `approve-signin` 只接受 `--data-dir`。`fintetherd --help` 上显示的其他选项属于较早的开发者模式，不是这套设置的一部分。

## 故障排查

| 你看到 | 解决 |
|---|---|
| 证书 / TLS 错误 | 如果网关使用私有 CA，设置 `FINTETHER_TLS_CA_FILE`；并检查地址是否与网关来源和证书名称一致 |
| `install requires an interactive terminal` | 在真实终端中运行（SSH 可以），不要从脚本运行 |
| `already paired` | 这个数据目录已经绑定过。使用一个新的、空的 `--data-dir` |
| 智能体已经在用另一台设备 | 使用智能体签发的绑定码，或在已绑定的设备上运行 `approve-signin` |
| 代码被拒绝 | 代码 10 分钟内有效，只能用一次。重新获取一个 |
| `connect` 时提示 `access.toml is missing` | 先用这个 `--data-dir` 运行 `fintetherd install` |
| 智能体收到 `access_file_invalid` | `access.toml` 无法解析。修正它（[字段](standard-contract.zh-Hans.md#允许清单文件)） |
| 智能体收到 `not_allowed` | 名字不在 `access.toml` 里 |
| `connect` 时提示 `access.toml does not match the allow-list you approved`，或智能体收到 `access_file_changed` | 文件在你批准之后被改过，或设备是在有批准机制之前安装的。检查文件，然后用这个 `--data-dir` 运行 `fintetherd approve-access` |
| `connect` 时提示 `FinShield could not confine a test command` | [FinShield 故障排查](finshield.zh-Hans.md#故障排查) |
| 处于公司代理之后的设备无法连接 | `fintetherd` 直接连接，不使用 `HTTP(S)_PROXY`。设备需要能直接向外访问网关端口 |
