[English](getting-started.md) · **简体中文**

# 快速开始

本页按顺序把整个设置流程走一遍，每一步都链接到详细指南。新词的解释见[概念与术语](concepts.zh-Hans.md)。逐字段的参考见 [Standard 路径](standard-path.zh-Hans.md)。

**Standard [v0.2.0](https://github.com/finogeeks/fintether/releases/tag/v0.2.0)** 已发布。请使用下方的安装命令（若你在开发 FinTether，可改为[从源码构建](build-from-source.zh-Hans.md)）。请将安装脚本 URL 固定到发布标签；`main` 上的安装 URL 仅作方便之用。

![FinTether 架构](architecture.png)

## 最终你会得到

- 一个**网关**，地址是 HTTPS 地址，例如 `https://localhost:8788` 或 `https://gw.example.com:8788`。
- 一台**设备**（你的 Mac 或 Linux 电脑），已绑定到你的智能体，并有一个 `access.toml`，列出智能体可以在这台设备上运行什么。
- 一个**智能体**（Cursor、Codex 或你自己的），可以列出你的设备并运行这些条目。

你不需要打开任何网关页面去授予工具、设备或调用。访问权限在设备上决定，就在你安装 `fintetherd` 的时候。

## 你需要准备

| | 一台电脑（试用） | 两台或更多机器 |
|---|---|---|
| 网关机器 | 与设备是同一台电脑 | 设备能够访问的任何一台机器：你网络中的 Linux 机器、云主机，或运行 Docker 的 Mac |
| 域名 | 不需要（`localhost`） | 可选。只要证书包含它，私有 IP 或局域网名称都可以 |
| TLS 证书 | 用 `scripts/gen-test-tls.sh` 生成的测试 CA | 私有或自签名 CA，或公共证书（[方式](gateway-setup.zh-Hans.md#2-获取-tls-证书)） |
| 设备 | Mac 或 Linux | Mac 或 Linux。Windows 暂不属于 Standard |
| 程序 | 发布安装脚本安装的 `fintetherd`；Linux 上网关用 `install-gateway.sh`，Mac 上用发布的网关 Docker 镜像 | 同左 |
| 智能体 | 任何支持 OAuth 2.1 + PKCE 的 MCP 客户端，或 `curl` | 同左 |

官方网关二进制适用于 Linux。没有原生的 macOS 网关二进制；在 Mac 上请用 Docker 运行网关。

## 1. 安装

在每台 Mac（Apple silicon）或 Linux x64 设备上安装 **fintetherd**：

```sh
VER=0.2.0
curl -fsSL "https://raw.githubusercontent.com/finogeeks/fintether/v${VER}/install.sh" | env FINTETHER_VERSION="${VER}" sh
```

在 Linux x64 或 arm64 上安装 **网关和 CLI**：在 [v0.2.0 发布页](https://github.com/finogeeks/fintether/releases/tag/v0.2.0) 下载 `install-gateway.sh` 与 `SHA256SUMS`，核对脚本行并阅读脚本后执行：

```sh
sudo env FINTETHER_VERSION=0.2.0 sh install-gateway.sh
```

Mac 上网关主机请从发布页加载 `fintether-gateway-v0.2.0-linux-amd64.docker.tar` 或 arm64 归档（或从本仓库构建镜像）。见 [在 Docker 中运行网关](gateway-setup.zh-Hans.md#在-docker-中运行网关mac)。

安装程序会用同一标签下的 `SHA256SUMS` 校验压缩包。二进制未签名。详情：[fintetherd](fintetherd.zh-Hans.md)、[网关部署](gateway-setup.zh-Hans.md)、[从源码构建](build-from-source.zh-Hans.md)。

## 2. 启动网关

网关需要一张 HTTPS 证书和一个私有数据文件夹。任选其一：

- **在一台电脑上试用：**按[本地试用](standard-quickstart.md)（英文）操作。它会生成测试证书，并在 `localhost` 上运行全部程序。
- **Linux 机器或服务器：**[部署网关](gateway-setup.zh-Hans.md)。
- **Mac：**[在 Docker 中运行网关](gateway-setup.zh-Hans.md#在-docker-中运行网关mac)。

首次启动时，**在网关机器上**打开网关的设置页面（`http://127.0.0.1:8790/setup`，或通过 SSH 隧道），设定一个至少 15 个字符的设置密码。在完成之前，网关对每个请求都回复 **Request refused**（日志中为 `owner_not_provisioned`）。这个密码只是让网关开始提供服务，不是用来授予设备、智能体或命令的地方。设置完成后，在每台机器上用 `fintetherd install` 绑定设备；本指南中的任何步骤都不使用所有者网页登录。

## 3. 让智能体登录

把智能体指向 `https://<你的网关>/mcp`（[接入智能体](connect-an-agent.zh-Hans.md)）。优先使用公网 HTTPS 客户端元数据文档（Client ID Metadata Document）的 URL 作为 `client_id`；否则用 `POST /oauth/register` 登记。然后在浏览器中打开登录页面（`/oauth/authorize`）。

该页面显示智能体的名称和一个登录码，例如 `0JR2-VPCY-81P2-GZFD`。登录码只能使用一次，**10 分钟后过期**。页面会等待；请保持打开。它不是用来授予工具的页面。在页面保持打开期间，请在**约一分钟内**完成设备上的 **`fintetherd install`**（第一台设备）或 **`fintetherd approve-signin`**（之后的登录）——这是与 10 分钟登录码有效期不同的较短窗口（Hermes 等 OAuth 客户端对时间更敏感）。

## 4. 在设备上安装 `fintetherd`

在 Mac 或 Linux 电脑上，打开一个真正的终端（SSH 也可以）：

```sh
mkdir -p -m 700 ~/.fintether
fintetherd install --data-dir ~/.fintether
# 可选：fintetherd install --data-dir ~/.fintether --name "办公室 Mac"
```

`fintetherd install` 会询问：

1. **Gateway address**（网关地址）：与网关来源完全一致，例如 `https://gw.example.com:8788`。
2. **设备名称**：你自取的一个标签（1–64 个字符），在 `list_devices` 里显示为 `display_name`。在终端里按 Enter 可接受本机主机名作为默认值。也可以用 `--name` 传入（脚本场景下没有 TTY 时必须带 `--name`）。
3. **Code**（码）：第 3 步的登录码（输入时不显示）。
4. **Access**（访问）：`1` 工作区，`2` 命名命令，或 `3` 两者都要。
   - **工作区**让智能体可以运行任何命令行，起始目录是你指定的文件夹，例如 `~/code/app`。适合构建和测试。
   - **命名命令**是一个精确的 argv，例如 `make,build`。这个名字下不会运行其他任何东西。
5. 如果你选择了工作区，会有一条警告：`in` 是起始目录，不是限制边界。命令仍然可以访问你的用户账号能访问的任何东西。FinShield 是一个独立产品，可以限制命令。回答 `yes` 继续。
6. **Bind this device to that agent?**（把这台设备绑定到该智能体？）终端会显示智能体的名称和 `client_id`。只有当这次登录是你发起的，才回答 `yes`。

这会写出 `~/.fintether/access.toml`（权限 `0600`），在 `device_profile.json` 里保存设备名称，并完成绑定。`device_id` 仍是 `call_device_tool` 用的稳定标识；名称供你和智能体辨认。若要在这台电脑上改标签，运行 `fintetherd rename --name "…" --data-dir ~/.fintether`，然后重启 `fintetherd connect` 以同步到网关。

随后智能体的登录页面会自动继续回到智能体，智能体拿到它的令牌。

私有或自签名 CA：在每条 `fintetherd` 命令前加上 `FINTETHER_TLS_CA_FILE=/path/to/ca.pem`。

## 5. 保持设备连接

```sh
fintetherd connect --data-dir ~/.fintether
```

让它保持运行，或作为后台服务运行（[fintetherd 使用指南](fintetherd.zh-Hans.md)）。它不运行时，设备显示为 `offline`，对它的调用会立即失败。

## 6. 让智能体干活

对智能体说：*“用 fintether 工具：列出我的设备，然后在我的设备上运行工具 `read_hello`。”* 它会调用 `list_devices`，再用设备的 `device_id` 和 `access.toml` 中的一个条目名称调用 `call_device_tool`。命令运行期间，stdout 和 stderr 会流式返回；最后返回退出码，或 `timed_out`。[First task](first-task.md)（英文）完整演示一次调用。

要修改智能体可以运行的内容，在设备上编辑 `access.toml`，然后运行 `fintetherd approve-access --data-dir ~/.fintether` 并确认。在你批准这次修改之前，设备会拒绝调用。

## 之后：更多电脑和新的登录

| 你想要… | 这样做 |
|---|---|
| 为同一个智能体添加另一台电脑 | **不要**再发起一次登录。用智能体的访问令牌通过 `POST /v1/device-binding-codes` 签发绑定码（HTTP 请求，不是 MCP 聊天），在新电脑上运行 `fintetherd install` 并输入该绑定码。智能体一旦已有设备，新电脑上的登录码会被拒绝 |
| 批准智能体的下一次登录（新会话、丢失刷新令牌） | 在 **已经绑定该智能体** 的电脑上运行 `fintetherd approve-signin --data-dir ~/.fintether`，输入该智能体登录页面上的 **登录码**。这不是添加设备的方式。新会话可以访问该智能体的所有设备，每台设备仍受它自己的 `access.toml` 限制 |
| 让智能体停止使用某台设备 | 智能体用访问令牌调用 `POST /v1/device-binds/revoke` |

逐步说明（用 `curl` 签发、在新 Mac 或 Linux 上 install、与 `approve-signin` 的区别）：[设备、登录与撤销 § 添加另一台电脑](pairing-and-approvals.zh-Hans.md#添加另一台电脑)。

## 出问题时

| 你看到 | 原因 | 解决 |
|---|---|---|
| 每个请求都显示 **Request refused**；网关日志显示 `owner_not_provisioned` | 还没有完成一次性设置 | 在网关机器上打开 `http://127.0.0.1:8790/setup`，设定设置密码 |
| 网关退出并提示 `FINTETHER_ADMIN_TOKEN must be set` | 启动时没有 `--owner-origin` | 加上 `--owner-origin https://你的主机:端口` |
| 网关日志出现 `host_mismatch` 或 `post_origin_missing_or_mismatch` | 使用的地址与网关来源不完全一致 | 所有地方都用相同的协议、主机名和端口 |
| `forwarded_header_forbidden`（403） | 网关前面有反向代理或 Cloudflare 橙色云 | 直接连接；Cloudflare DNS 设为“仅 DNS”（灰色云） |
| 设备：TLS / 证书错误 | 私有或测试证书 | 在 `install`、`approve-signin` 和 `connect` 时设置 `FINTETHER_TLS_CA_FILE` 指向 CA 文件 |
| `install` 提示该智能体已经在使用另一台设备 | 你在第二台电脑上输入了登录码 | 用 `POST /v1/device-binding-codes` 和智能体的访问令牌签发绑定码（[说明](pairing-and-approvals.zh-Hans.md#添加另一台电脑)），或仅在已绑定电脑上为新的 OAuth 会话运行 `approve-signin` |
| `install` 提示 `already paired` | 该数据文件夹已经绑定 | 使用一个新的空 `--data-dir` |
| `call_device_tool` 返回 `offline` | 该设备上没有运行 `fintetherd connect` | 重新启动它 |
| `not_allowed` | 该名称不在这台设备的 `access.toml` 中 | 在设备上添加该条目，或调用列出的名称 |

更多：[部署网关 § 故障排查](gateway-setup.zh-Hans.md#故障排查)。
