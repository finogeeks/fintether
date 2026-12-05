[English](fintetherd.md) · **简体中文**

# fintetherd 使用指南（设备守护进程）

`fintetherd` 运行在你希望智能体使用其文件和工具的电脑上。它主动**向外**连接你的网关，所以设备上不需要开放任何端口。它只开放你选定的文件夹和命令。

**支持的设备：**Apple 芯片的 macOS，以及 Linux（x86_64）。Windows 正在开发中，暂不可用。不支持 Intel 芯片的 Mac。

## 1. 安装

### 安装脚本（推荐）

仅支持 **Apple 芯片 macOS** 与 **Linux x86_64**。安装脚本会拒绝 Windows、Intel Mac 与 Linux arm64 设备。

推荐（安装脚本与二进制来自同一发布标签）：

```sh
VER=0.1.2
curl -fsSL "https://raw.githubusercontent.com/finogeeks/fintether/v${VER}/install.sh" | env FINTETHER_VERSION="${VER}" sh
```

便捷方式（跟踪 `main` 分支，生产环境不推荐）：

```sh
curl -fsSL https://raw.githubusercontent.com/finogeeks/fintether/main/install.sh | sh
```

- **macOS：**安装到 `~/Library/Application Support/FinTether/bin/`，并在旁边放置 `uninstall-macos.sh`。
- **Linux：**安装到 `~/.local/bin`（可用 `FINTETHER_INSTALL_DIR` 覆盖）。网关安装脚本使用 `FINTETHER_PREFIX`；设错变量会静默回退到默认路径。
- 校验和：只核对 `SHA256SUMS` 中与当前压缩包对应的一行（仅在紧急情况下设置 `FINTETHER_INSECURE_SKIP_CHECKSUM=1`）。
- 本地 `FINTETHER_DOWNLOAD_BASE` 镜像目录只会校验该目录中的 `SHA256SUMS`；可信度取决于准备该镜像的一方。
- 可选 `--service`：写入 systemd 用户单元（Linux），或在 `~/Library/Application Support/FinTether/launchd/` 写入 **暂存** 的 LaunchAgent plist（配对完成后再复制到 `~/Library/LaunchAgents/`）。

安装脚本不会修改 shell rc 文件；如需要会提示你导出 `PATH`。

### 手动从发布压缩包安装

1. 从 [Releases 页面](https://github.com/finogeeks/fintether/releases) 下载 `fintetherd-v<版本>-macos-arm64.tar.gz` 或 `fintetherd-v<版本>-linux-x64.tar.gz` 及 `SHA256SUMS`。
2. 核对压缩包哈希与 `SHA256SUMS` 中对应行（若只下载一个压缩包，不要对整个 `SHA256SUMS` 执行 `sha256sum -c`）。
3. **macOS：**`bash packaging/device/macos/install.sh ~/Downloads/...`（调用仓库根目录 `install.sh`）。
4. **Linux：**解压后复制到 `~/.local/bin/`，或 `sh install.sh /path/to/archive.tar.gz`。

程序**未经签名**。请从 [Releases 页面](https://github.com/finogeeks/fintether/releases) 下载，或使用英文设备技能 [skills/fintetherd-setup/SKILL.md](../skills/fintetherd-setup/SKILL.md)。[从源码构建](build-from-source.zh-Hans.md) 仅供开发者。

### macOS：允许运行未签名的程序

FinTether 的程序目前还没有经过 Apple 签名或公证，所以第一次运行会被 Gatekeeper 拦截，提示 Apple 无法检查其是否包含恶意软件。

1. 在“终端”中运行一次 `fintetherd --help`。macOS 会拦截它；点击**完成**（不要点“移到废纸篓”）。
2. 打开**系统设置 → 隐私与安全性**，向下滚动到**安全性**，会看到“已阻止使用 fintetherd…”。点击**仍要打开**，并用密码或触控 ID 确认。
3. 再次运行 `fintetherd --help`，如有提示选择**打开**。之后就可以正常运行了。

只对已经按上面第 2 步校验过的文件这样做。

## 2. 为设备的文件选一个位置

`fintetherd` 把身份信息和设置保存在一个**数据目录**中。请为所有操作（配对、连接、后台服务）使用同一个固定的私有文件夹：

```sh
DATA="$HOME/.local/share/fintetherd"
mkdir -p -m 700 "$DATA" "$DATA/read" "$DATA/write"
```

始终传入 `--data-dir "$DATA"`。不传的话，`fintetherd` 会使用你当前所在文件夹下的 `./fintetherd-data`，后台服务就找不到配对信息了。

目录里会有：

| 文件 | 是什么 | 需要备份吗 |
|---|---|---|
| `device.key` | 设备的私有身份密钥 | 需要，私下保存 |
| `pairing.json` | 设备归属哪个网关和所有者，以及固定的网关公钥 | 需要 |
| `trusted-gateway-roster.json`、`connection.count` | 连接记录 | 不需要 |
| `owner-wss-audit/events.jsonl` | 设备的审计日志 | 需要 |
| `execution-ledger/history.jsonl` | 已批准执行的历史 | 可选 |
| `policy.json`、`tools.toml` | 你的设置（由你创建） | 需要 |
| `finsafe-policies/` | 生成的 FinShield 包装策略（仅 FinShield 后端） | 不需要 |

## 3. 将设备与网关配对

你需要一个配对码：在 `https://<你的网关>/owner` 登录，进入 **Devices → Create pairing code**。配对码 15 分钟内有效，只能使用一次。

```sh
fintetherd pair --data-dir "$DATA"
```

它会问三个问题：

1. `Gateway address:`：你的所有者源地址，必须完全一致，例如 `https://gw.example.com:8788`。
2. `Pairing code:`：粘贴配对码（输入时不显示）。
3. `This device will be controlled by: … Pair this device? [y/N]:`：只有当显示的是你的账号时才输入 `yes`。

看到 `Paired.` 即成功。配对本身不会建立连接，那是下一步。配对的含义详见[配对与审批](pairing-and-approvals.zh-Hans.md)。

`fintetherd pair` 参数：

| 参数 | 含义 |
|---|---|
| `--data-dir PATH` | 保存设备身份的位置。必须是私有（`0700`）文件夹。默认 `./fintetherd-data`。 |
| `--execution-backend builtin\|finsafe` | 只检查 FinShield 是否可用（预检）。不会保存任何设置；在 `connect` 时还要再选择后端。 |
| `--finsafe-bin PATH` | 用于该检查的 FinShield `finsafe` 程序路径。 |

保护你的规则：配对码不接受通过命令行参数或环境变量传入；`pair` 需要真实的终端（SSH 可以）；设置了不安全的测试变量时它会拒绝运行。

## 4. 选择设备共享的内容

创建策略文件。下面这个允许智能体读取，并允许它们*申请*写入（每次写入仍需你点击批准）：

```sh
printf '%s\n' '{"default":"deny","tiers":{"read":"allow","write":"allow"}}' > "$DATA/policy.json"
chmod 600 "$DATA/policy.json"     # 必须；其他人可读的策略文件会被 connect 拒绝
echo "hello from my device" > "$DATA/read/hello.txt"
```

| 策略字段 | 含义 |
|---|---|
| `tiers.read` / `tiers.write` / `tiers.destructive` | 每类操作分别设为 `allow`（允许）、`prompt`（每次询问所有者）或 `deny`（拒绝） |
| `default` | 未列出的类别使用的值。请保持 `deny`。 |

每次调用都会重新读取该文件，修改立即生效。无论策略怎么写，**每次写入仍然需要你点击批准**。

**可选：提供你自己的命令**，写在 `$DATA/tools.toml` 中（权限 `0600`，自动重新加载）：

```toml
[[tools]]
name = "say_hi"
description = "Echo a greeting"
kind = "command"
intent = "read"            # read = 允许读取时无需审批即可运行；write/destructive = 需要审批
command = "/bin/echo"
args_template = ["hi", "{{who}}"]
input_schema = { type = "object", properties = { who = { type = "string" } }, required = ["who"] }
timeout_secs = 30
```

标为 `intent = "read"` 的命令**不会**征求你的同意就运行，所以只把真正无害的命令标为读取。更多字段见 [developer-guide.md](developer-guide.md)（英文）。

## 5. 连接并保持在线

```sh
fintetherd connect --data-dir "$DATA" \
  --read-root "$DATA/read" \
  --write-root "$DATA/write" \
  --policy-file "$DATA/policy.json"
```

看到 `Owner-authenticated WSS connected` 即已连接。所有者 **Devices** 页面会显示设备在线。网络中断或网关重启后，它会自动重连。

### 网关中断后的重连（owner-pinned `connect`）

`fintetherd connect` 在 owner-pinned 模式下遇到**可重试**的传输错误时会一直重试，直到你停止进程；网关恢复后无需重新配对。退避从 **250 ms** 起指数增加，单次等待上限 **15 秒**（`min(250 × 2^(attempt−1), 15_000)` ms）。成功连上后会重置计数。可能出现 `Owner-pinned transport interrupted; retrying with fresh proof.`；审计日志会记录 `transport_retry`。

可重试：连接被拒/重置、管道断开、超时、WebSocket 异常关闭、升级时的 HTTP **5xx** 等。**致命**错误（进程退出）：证书/TLS、配对或 owner 上下文不一致、签名校验失败、数据目录权限问题等。

`fintetherd connect` 参数：

| 参数（环境变量） | 含义 |
|---|---|
| `--data-dir PATH` | 与配对时相同的文件夹 |
| `--read-root DIR` | 智能体唯一可以读取的文件夹（`fs_read`）。需要同时提供 `--policy-file`。 |
| `--write-root DIR` | 智能体唯一可以写入的文件夹（`fs_write`）。需要 `--read-root` 和 `--policy-file`。每次写入都等待你批准。 |
| `--policy-file FILE` | 你的 `policy.json` |
| `--execution-backend builtin\|finsafe`（`FINTETHER_EXECUTION_BACKEND`） | `builtin`（默认）在你的文件夹内直接运行工具；`finsafe` 让每个工具都在 FinShield 中运行，FinShield 缺失时工具不会运行。见[使用 FinShield](finshield.zh-Hans.md)。 |
| `--finsafe-bin PATH`（`FINSAFE_BIN`） | FinShield 的 `finsafe` 程序路径 |
| `--finsafe-policy-dir PATH`（`FINSAFE_POLICY_DIR`） | 生成的 FinShield 策略存放位置。默认 `<数据目录>/finsafe-policies`。 |
| `--environment-policy FILE` | 允许智能体在这台设备上准备托管的 Python/Node 环境。进阶功能；不能与 FinShield 同时使用。见 [environment-preparation.md](environment-preparation.md)（英文）。 |
| `FINTETHER_TLS_CA_FILE`（仅环境变量） | 如果网关没有使用公共证书，这里填你的私有或测试 CA 文件。`pair` 和 `connect` 都要设置。 |

不传 `--read-root` 和 `--policy-file` 时，设备可以连接，但不提供任何文件工具。

智能体发来的路径总是相对于你的根目录。绝对路径、`..` 以及指向外部的符号链接都会被拒绝。

## 6. 在后台运行

### Linux（systemd 用户服务）

`~/.config/systemd/user/fintetherd.service`：

```ini
[Unit]
Description=FinTether device daemon
After=network-online.target

[Service]
ExecStart=%h/.local/bin/fintetherd connect \
  --data-dir %h/.local/share/fintetherd \
  --read-root %h/.local/share/fintetherd/read \
  --write-root %h/.local/share/fintetherd/write \
  --policy-file %h/.local/share/fintetherd/policy.json
Restart=on-failure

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

**配对完成后**，将 plist 复制到 LaunchAgents（使用 `--service` 安装时，模板会留在 `~/Library/Application Support/FinTether/launchd/ai.finaios.fintetherd.plist`）。也可手动保存为 `~/Library/LaunchAgents/ai.finaios.fintetherd.plist`，把 `YOUR_USER` 换成你的用户名；如果安装在其他位置，也要修改程序路径：

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>ai.finaios.fintetherd</string>
  <key>ProgramArguments</key>
  <array>
    <string>/Users/YOUR_USER/Library/Application Support/FinTether/bin/fintetherd</string>
    <string>connect</string>
    <string>--data-dir</string><string>/Users/YOUR_USER/.local/share/fintetherd</string>
    <string>--read-root</string><string>/Users/YOUR_USER/.local/share/fintetherd/read</string>
    <string>--write-root</string><string>/Users/YOUR_USER/.local/share/fintetherd/write</string>
    <string>--policy-file</string><string>/Users/YOUR_USER/.local/share/fintetherd/policy.json</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>/Users/YOUR_USER/.local/share/fintetherd/daemon.log</string>
  <key>StandardErrorPath</key><string>/Users/YOUR_USER/.local/share/fintetherd/daemon.err.log</string>
</dict>
</plist>
```

```sh
launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/ai.finaios.fintetherd.plist
launchctl enable "gui/$(id -u)/ai.finaios.fintetherd"
```

使用私有 CA 时，在 plist 中添加 `EnvironmentVariables` 字典并设置 `FINTETHER_TLS_CA_FILE`。

## 7. 其他命令

| 命令 | 作用 |
|---|---|
| `fintetherd env …` | 在本设备上准备和检查语言运行环境（`prepare`、`list`、`check`、`register`、`catalog`）。与 `--environment-policy` 配合使用。见 `fintetherd env --help`。 |
| `fintetherd --version` | **计划在后续版本提供。**当前尚不可用。 |
| `fintetherd update` | **计划在后续版本提供。**在此之前请参阅[更新](updating.zh-Hans.md)。 |

**请忽略直接运行 `fintetherd --help` 时显示的参数**（`--gateway-ws`、`--key-file`、`--sandbox-root`、`--approval-mode`、`--device-token-file`、`--demo` 等）。它们属于只供开发使用的旧版令牌模式。请改用 `fintetherd pair --help` 和 `fintetherd connect --help`。

## 故障排查

| 你看到 | 解决 |
|---|---|
| `guided pairing is not supported on this platform yet` | 你在 Windows 上。目前请使用 Mac 或 Linux 设备。 |
| `pair` 或 `connect` 时出现证书 / TLS 错误 | 如果网关使用私有 CA，设置 `FINTETHER_TLS_CA_FILE`；检查地址是否与所有者源地址一致 |
| 配对码被拒绝 | 配对码 15 分钟有效且只能用一次。重新生成一个。 |
| `connect` 拒绝策略文件 | `chmod 600 "$DATA/policy.json"` |
| 已连接，但智能体看不到文件 | 没有传 `--read-root` 和 `--policy-file` |
| `owner execution backend unavailable; no fallback` | 选择了 FinShield 后端，但 `finsafe` 缺失或损坏。见[使用 FinShield](finshield.zh-Hans.md#故障排查)。 |
| 处于公司代理之后的设备无法配对 | `fintetherd pair` 直接连接，不使用 `HTTP(S)_PROXY`。设备需要能直接向外访问网关端口。 |
