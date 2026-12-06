[English](getting-started.md) · **简体中文**

# 快速开始

本页按顺序带你把整个流程走一遍，每一步都链接到详细指南。新词的解释见[概念与术语](concepts.zh-Hans.md)。

https://github.com/user-attachments/assets/10c760e0-1e1f-45a6-811d-98bb4be90afa

![FinTether 架构](architecture.png)

## 最终你会得到

- 运行在设备能够访问的机器上的**网关**，地址形如 `https://localhost:8788` 或 `https://gw.example.com:8788`。
- 一台**设备**（你的 Mac 或 Linux 电脑），已与网关配对并保持连接，共享一个只读文件夹和一个可写文件夹。
- 一个**智能体**（Cursor、Codex 或你自己的），可以读取该文件夹中的文件，写入前会征求你的同意。

## 你需要准备

| | 本地或私有 CA | 公网 Linux 服务器（可选） |
|---|---|---|
| 网关机器 | 设备能够访问的任何一台机器。官方二进制适用于 Linux x64 或 arm64。在 Mac 上用 Docker 运行网关（没有原生的 macOS 网关程序）。纯二进制单机试用仅限 Linux x64。 | 一台有公网 IP 的 Linux 服务器或云主机 |
| 域名 | 可选（用 `localhost` 即可） | 一个你能管理的域名，例如 `gw.example.com` |
| TLS 证书 | 网关使用自己的证书。私有或自签名 CA 即可（仓库脚本可以生成测试证书）。 | 公共证书，例如 Let's Encrypt 的免费证书（[方法](gateway-setup.zh-Hans.md#2-获取-tls-证书)） |
| 设备 | 同一台电脑，或另一台能够访问网关的机器 | 任意 Mac（Apple 芯片）或 Linux 电脑。暂不支持 Windows。 |
| 智能体 | Cursor、Codex 或 `curl` | 同左 |
| 程序 | `fintether-gateway`、`fintetherd`，以及本仓库的一份副本（用其中两个辅助脚本） | 同左 |

**获取程序：**请从 [Releases 页面](https://github.com/finogeeks/fintether/releases) 下载 **v0.1.2** 压缩包，并用 `SHA256SUMS` 校验；或使用同一 tag 的 `install.sh` / `install-gateway.sh`。**交给智能体安装**（两台机器、无需 Rust）：[agent-setup.md](agent-setup.md) 与 `skills/`（**v0.1.2** tag 已包含技能；tag 内技能文本仍写着 `0.1.0`，下载请用 **0.1.2**）。第一次读到设备上的文件：[first-task.md](first-task.md)（英文）。从源码构建仅供开发者：[build-from-source.zh-Hans.md](build-from-source.zh-Hans.md)。

**生产标准网关**请优先使用 musl **网关压缩包**或 `install-gateway.sh`。**Docker 标准所有者模式**见 [packaging/gateway/README.md](../packaging/gateway/README.md)（在本仓库构建镜像与 compose；宿主机仅发布环回 `127.0.0.1:8790:8790` 与 `127.0.0.1:8788:8788`；尚非主要生产安装方式）。仓库根目录的 `docker-compose.yml` 仅为旧版令牌 / 测试用途。

## 先在一台电脑上试用

**常规布局是两台机器**（见 [agent-setup.md](agent-setup.md)）。本节为**可选**单机试用。

在 **v0.1.2** 上，只有 **Linux x86_64** 能用发布版二进制在同一台机器上同时跑网关与 `fintetherd`。没有 macOS 网关包，Mac 上无法做纯二进制单机试用。需要编译流程请参阅 [standard-quickstart.md](standard-quickstart.md)（需 Rust，非智能体路径）。

以下单机流程面向 **Linux**：在同一台电脑上跑网关、设备与智能体，使用一次性测试证书。请在本仓库副本根目录运行命令，或在 Linux x64 上把 [agent-setup.md](agent-setup.md) 交给智能体。

### 1. 生成测试证书

```sh
export FT="$HOME/fintether-trial"        # 只用于本次试用的新文件夹
mkdir -p -m 700 "$FT"
bash scripts/gen-test-tls.sh "$FT/tls"
```

这会创建一个私有测试 CA（`ca.pem`）和一张 `localhost` 的证书。只有你明确告知 `ca.pem` 的程序才会信任它，用于试用没有问题。

### 2. 启动网关

```sh
fintether-gateway \
  --owner-origin https://localhost:8788 \
  --http-bind 127.0.0.1:8788 \
  --owner-setup-bind 127.0.0.1:8790 \
  --data-dir "$FT/gateway-data" \
  --tls-cert "$FT/tls/fullchain.pem" --tls-key "$FT/tls/privkey.pem"
```

让它在这个终端里保持运行。各参数含义：

- `--owner-origin https://localhost:8788`：所有人都要使用的精确地址，同时开启安全的标准模式。
- `--http-bind 127.0.0.1:8788`：主 HTTPS 监听的位置（试用时只限本机）。
- `--owner-setup-bind 127.0.0.1:8790`：一次性密码设置页面的位置。
- `--data-dir`：网关保存状态的位置。`--tls-cert` / `--tls-key`：第 1 步生成的证书文件。

### 3. 设置所有者密码

在这台电脑的浏览器中打开 **http://127.0.0.1:8790/setup**。你自己设定至少 15 个字符的密码。FinTether 不会生成密码，不会发邮件，之后也不会再显示它。这个页面只能使用一次，提交后关闭（HTTP 410）。这个页面不会写出密码文件。

然后打开 **https://localhost:8788/owner**，用这同一个密码登录。浏览器会对测试证书发出警告；仅在本次试用中继续（或者把 `$FT/tls/ca.pem` 导入一个单独的浏览器配置文件）。

该页面上的 **Verify password again**（重新验证密码）要的是这同一个密码。它不是新账号，也不会改密码。它把新鲜度刷新大约 15 分钟，配对和之后的审批需要这段时间。

### 4. 配对设备

在所有者页面进入 **Devices → Create pairing code**（设备 → 创建配对码）。然后在第二个终端中：

```sh
export FT="$HOME/fintether-trial"
export FINTETHER_TLS_CA_FILE="$FT/tls/ca.pem"    # 信任测试证书（仅试用）
mkdir -p -m 700 "$FT/device"
fintetherd pair --data-dir "$FT/device"
```

回答三个问题：网关地址填 `https://localhost:8788`，粘贴配对码（输入时不显示），如果显示的账号是你的就输入 `yes`。看到 `Paired.` 即成功。

### 5. 选择设备共享的内容并连接

```sh
mkdir -p -m 700 "$FT/read" "$FT/write"
echo "hello from my device" > "$FT/read/hello.txt"
printf '%s\n' '{"default":"deny","tiers":{"read":"allow","write":"allow"}}' > "$FT/policy.json"
chmod 600 "$FT/policy.json"

fintetherd connect --data-dir "$FT/device" \
  --read-root "$FT/read" --write-root "$FT/write" --policy-file "$FT/policy.json"
```

看到 `Owner-authenticated WSS connected` 即表示已连接，让它保持运行。**Devices** 页面会显示设备在线。

### 6. 接入智能体

任选其一：[Cursor](connect-an-agent.zh-Hans.md#cursor-桌面版与-cursor-cli)、[Codex CLI](connect-an-agent.zh-Hans.md#codex-cli)，或[其他任何 MCP 客户端 / curl](connect-an-agent.zh-Hans.md#其他任何-mcp-客户端)。试用时网关地址用 `https://localhost:8788`，并让智能体信任你的测试 CA（各小节有说明）。浏览器要密码时，填第 3 步你自己设定的所有者密码。先在 `/owner` 登录，再打开智能体的同意页。说明见[所有者密码](connect-an-agent.zh-Hans.md#所有者密码)。

### 7. 让智能体干活

对智能体说：*“用 fintether 工具列出我的设备，然后读取我设备上的 hello.txt。”* 它会调用 `list_devices`，再用 `fs_read` 调用 `call_device_tool`，得到 `hello from my device`。

然后让它写入 `note.txt`。智能体会拿到一个审批链接。以所有者身份登录后打开它，点击 **Approve**（批准）。文件就会出现在 `$FT/write` 中。

### 清理

用 Ctrl-C 停止两个程序，删除 `$FT`。

## 下一步：两台机器，或一台公网服务器

| 步骤 | 指南 |
|---|---|
| 1. 在设备能够访问的机器上运行网关。公网 Linux 服务器加域名和证书是其中一个选项（[部署网关](gateway-setup.zh-Hans.md)）；私有或自签名 CA 也可以（[standard-quickstart](standard-quickstart.md)） | [部署网关](gateway-setup.zh-Hans.md) · [standard-quickstart](standard-quickstart.md) |
| 2. 通过 SSH 隧道创建所有者账号 | [部署网关 § 5](gateway-setup.zh-Hans.md#5-创建所有者账号) |
| 3. 在设备上安装 `fintetherd`、配对、后台运行 | [fintetherd 使用指南](fintetherd.zh-Hans.md) |
| 4. 在设备上加上 FinShield（推荐） | [使用 FinShield](finshield.zh-Hans.md) |
| 5. 登记并接入你的智能体 | [接入智能体](connect-an-agent.zh-Hans.md) |
| 6. 审批写入、撤销访问、查看审计日志 | [配对与审批](pairing-and-approvals.zh-Hans.md) |
| 之后：更新 | [更新](updating.zh-Hans.md) |

## 出问题时

第一次使用最常见的问题：

| 你看到 | 原因 | 解决 |
|---|---|---|
| 网关退出并提示 `FINTETHER_ADMIN_TOKEN must be set` | 启动时没有 `--owner-origin`，于是进入了旧的开发模式 | 加上 `--owner-origin https://你的主机:端口` |
| 网关日志出现 `host_mismatch` 或 `post_origin_missing_or_mismatch` | 你使用的地址与所有者源地址不完全一致 | 所有地方都用相同的协议、主机名和端口 |
| `forwarded_header_forbidden`（403） | 网关前面有反向代理或 Cloudflare 橙色云 | 直接连接；Cloudflare DNS 设为“仅 DNS”（灰色云） |
| 设备：TLS / 证书错误 | 私有或测试证书 | 在 `pair` 和 `connect` 时设置 `FINTETHER_TLS_CA_FILE` 指向 CA 文件 |
| `fintetherd connect` 拒绝策略文件 | `policy.json` 其他用户可读 | `chmod 600 policy.json` |
| 智能体收到 `device_offline` | `fintetherd connect` 没在运行 | 重新启动它 |
| 批准失败 | 密码校验已经超过大约 15 分钟 | 在 `/owner` 上点 **Verify password again**（重新验证密码），输入同一个所有者密码。这不会新建账号，也不会改密码。然后重试 |

更多：[部署网关 § 故障排查](gateway-setup.zh-Hans.md#故障排查)。
