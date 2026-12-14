[English](README.md) · **简体中文** · [繁體中文](README.zh-Hant.md)

# FinTether：给你的智能体一个遥控器

**智能体运行在云端，你的文件、代码仓库、命令行工具和屏幕在你自己的电脑上。FinTether 把两者连起来，而且从不在你的家庭或办公网络上开放端口。**

### 交给智能体安装（不必通读下方长篇文档）

> **让编码智能体为你安装 FinTether。** 在每一台参与的机器上，把下面这句话交给在那台机器上工作的编码智能体：
>
> ```
> 运行 `curl -fsSL https://raw.githubusercontent.com/finogeeks/fintether/main/docs/agent-install.md`，完整阅读全部内容，然后为我安装 FinTether。
> ```
>
> 智能体会按 [`docs/agent-install.md`](docs/agent-install.md)（英文）操作。它会先问自己所在的是哪台机器、承担什么角色（网关、设备守护进程或设备访问），然后完整阅读下表中对应的技能。安装过程中会停下来，等待你选择网关安装密码，并在每台设备上运行 `fintetherd install`，因此无法在无人参与的情况下完成。

你不必自己读完下面的每一份指南。在每一台参与的机器上，把本仓库交给你的智能体 — **[`https://github.com/finogeeks/fintether`](https://github.com/finogeeks/fintether)** — 并按机器角色加载对应的安装技能。技能只使用已发布的 **v0.4.0** 二进制（日常安装不需要在本机装 Rust）。

| 机器 | 技能文件（让智能体拉取此 URL） |
|---|---|
| **网关**（Linux 二进制，或 Mac 上 Docker；可以与设备不是同一台电脑） | [`https://raw.githubusercontent.com/finogeeks/fintether/main/skills/fintether-gateway-setup/SKILL.md`](https://raw.githubusercontent.com/finogeeks/fintether/main/skills/fintether-gateway-setup/SKILL.md) |
| **设备**（Mac 或 Linux — 你的文件与工具） | [`https://raw.githubusercontent.com/finogeeks/fintether/main/skills/fintetherd-setup/SKILL.md`](https://raw.githubusercontent.com/finogeeks/fintether/main/skills/fintetherd-setup/SKILL.md) |
| **设备访问**（`access.toml` — 远程智能体可运行什么） | [`https://raw.githubusercontent.com/finogeeks/fintether/main/skills/fintetherd-access/SKILL.md`](https://raw.githubusercontent.com/finogeeks/fintether/main/skills/fintetherd-access/SKILL.md) |

仍需你亲自完成的部分（网关一次性安装密码、在 `fintetherd install` 里输入代码）：[智能体安装概述](docs/agent-setup.md)（英文）。手动安装路径：[入门指南](docs/getting-started.zh-Hans.md)。

可以把 FinTether 看作给你的 AI 智能体的一个遥控器。通过它，智能体几乎可以调用你某一台电脑上的任意工具、在那里执行命令，并使用那块屏幕。你在安装守护进程时把允许清单写进那台电脑上的 `access.toml`，由此决定它可以做什么。列出的条目在智能体调用时运行。没有列出的任何东西都会在设备上被拒绝。你还可以在那台电脑上加上 FinShield 来限制命令的活动范围。

| 你可以让智能体做的事 | 会发生什么 |
|---|---|
| **远程计算机使用**（`screenshot`、`click`、`type`、`key`） | 智能体看见那台电脑的屏幕并在上面操作，经由你安装并命名的程序。一次调用只做一个动作。[如何设置](docs/computer-use.md)（英文） |
| **工作区**（`shell = true`），在你指定的文件夹里 | 智能体在那里运行项目的构建和测试。输出会流式返回，最后给出退出码 |
| **命名命令**（一条精确的 argv，例如 `make build`） | 智能体调用这个名字时运行 |
| 不在 `access.toml` 里的任何东西 | 在设备上被拒绝 |

**远程计算机使用**和这些命令走同一条路径。云端智能体可以在你的 Mac 或 Linux 电脑上截屏、点击、输入和按键。你安装一个程序，例如 [usecomputer](https://github.com/remorses/usecomputer) 或 [open-computer-use](https://github.com/opensymph/open-computer-use)，把它写进 `access.toml` 并批准。智能体调用 `desk_screenshot` 以及其他 `{条目}_{动作}` 工具。它不能自己选择程序，也不能传入 shell 命令。这类调用不经由 FinShield 运行。→ [远程计算机使用](docs/computer-use.md)（英文）

**举个例子。**一个云端编程智能体修好了一个 bug，但测试只能在你办公室的 Mac 上运行。安装时你为 `~/code/app` 选择了工作区。智能体让那台设备同步分支并运行构建。命令运行期间 stdout 和 stderr 会流式返回，结束时带上退出码。

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Works with FinShield](https://img.shields.io/badge/works%20with-FinShield-0a7)](https://finaios.ai/zh-hans/products/finshield/)

https://github.com/user-attachments/assets/bb398df7-f7fa-46fa-a0a5-3e933f0a02b6

*观看 47 秒概览* — 带旁白的动态示意图，用代码和 SVG 绘制（不是生成的图像，也不是客户或用户数据的录屏）。旁白为英文。如果播放器无法加载，可[下载 MP4](docs/media/fintether-explainer.mp4)（[英文字幕](docs/media/fintether-explainer.srt)）。

**下一步：**[智能体安装](#交给智能体安装不必通读下方长篇文档) · [了解各个组成部分](#工作原理) · [手动开始安装](#开始使用) · [运行第一个任务](docs/first-task.md)（英文）

## 遥控器在谁手里？

在智能体手里，而上面有什么由你决定。这和 [Claude Code Remote Control](https://code.claude.com/docs/en/remote-control) 这类手机“远程控制”功能方向正好相反：那类功能是**你**用手机去操控某一家厂商的、运行在你电脑上的智能体会话。如果你只需要用手机盯着那个会话，那类功能更简单：你不必自己运行网关。

FinTether 面向的是另一种情况：智能体运行在别处（云端智能体、服务器、另一台笔记本），需要伸手到**你的**电脑上做几件特定的事。任何通过 HTTPS 使用 MCP 的智能体都可以接入，不限模型，经过的是你自己托管的网关。

## 为什么不直接用 SSH、VPN 或隧道？

它们负责把机器连起来；FinTether 负责在连上之后限制智能体能做什么。

| | 给智能体一把 SSH 密钥 | VPN 或隧道 + 你自己的 MCP 服务器 | FinTether |
|---|---|---|---|
| 智能体能接触到什么 | 以该用户身份拿到完整 shell | 你的服务器暴露的一切 | 只有那台设备 `access.toml` 里的条目 |
| 命令何时运行 | 密钥可用时就会运行 | 除非你自己实现 | 列出的条目在被调用时运行。未列出的名字在设备上被拒绝 |
| 每个智能体的设备 | 按密钥 | 除非你自己实现 | 一个智能体，多台设备。智能体能看到每一台已登记的设备，包括离线的 |
| 设备所在网络是否需要入站端口 | 通常需要，或者用 VPN | 取决于工具 | 不需要：设备主动向外连接 |

## 工作原理

你不在电脑前，但要做的工作还在家里或办公室的那台电脑上：还没推送的代码仓库、磁盘上的导出文件、只能在本地运行的命令行工具、只有那台电脑才能看见的屏幕。有了 FinTether，你可以让云端或另一台电脑上的智能体连接到那台电脑，使用上面的文件、工具和屏幕继续完成工作。前提是那台电脑在线、已绑定到该智能体，并且该命令在它的允许清单里。

一共三个部分，全部由你自己运行：

| 部分 | 是什么 | 运行在哪里 |
|---|---|---|
| **网关**（`fintether-gateway`） | 由你自己运行。智能体登录并调用它，设备主动连到它。它确认智能体的身份并转发调用。它不决定设备可以运行什么。 | 设备能够访问的任何一台机器。官方网关二进制适用于 Linux（x64 或 arm64）；在 Mac 上用 Docker 运行（没有原生的 macOS 网关二进制）。网关使用自己的 TLS 证书（私有或自签名 CA 即可）。公有域名是可选的。 |
| **设备守护进程**（`fintetherd`） | 在存放文件和工具的电脑上后台运行的程序。它保存允许清单（`access.toml`），并主动**向外**连接你的网关，所以这台电脑的网络上不需要开放任何端口。 | 你希望智能体访问的 Mac 或 Linux 电脑。见[平台](#平台)。 |
| **你的智能体** | 任何通过 HTTPS 使用 [MCP](https://modelcontextprotocol.io/) 的 AI 智能体：Cursor、Codex、你自己的运行框架。FinTether 不包含聊天应用，也不包含大模型。 | 任何地方：云端、你的笔记本、另一台服务器 |

还有一个人：**你，所有者**。你把网关启动一次。在每台设备上运行 `fintetherd install`，把它绑定到你的智能体，并选择该智能体在那里可以运行什么。之后你只和智能体交谈。你不需要再回到网关页面去授予工具或批准调用。

![FinTether 架构：智能体调用网关；设备主动外连；允许清单在设备上运行；可选的 FinShield。](docs/architecture.png)

一次请求的路径：智能体调用你网关的 MCP 地址 → 网关检查智能体的令牌，并通过设备主动建立的连接转发调用 → `fintetherd` 只在该条目位于 `access.toml` 时运行它，流式返回 stdout 和 stderr，并报告退出码。`in` 是起始目录，不是隔离墙。FinShield 是另一个产品，它可以限制命令的活动范围。

## 开始前需要准备

- **一台能运行网关、且设备能够访问的机器。**它可以和设备是同一台电脑，也可以是任何其他机器。官方网关二进制适用于 Linux（x64 或 arm64）；在 Mac 上用 Docker 运行网关。网关使用自己的 TLS 证书（私有或自签名 CA 即可）。公有域名是可选的。
- **设备：**一台 Mac 或 Linux 电脑，智能体工作期间必须在线。如果设备休眠或 `fintetherd connect` 没在运行，这次工具调用会立即失败，没有离线队列。
- **自备智能体和模型。**FinTether 不带聊天界面，也不带大模型，也不负责运行你的智能体或让它保持运行。
- **Rust** 仅在你[从源码构建](docs/build-from-source.zh-Hans.md)时需要。发布安装请用下方的脚本。
- **规划好限制。**每台设备上的允许清单，以及可选的 FinShield，是你收紧智能体能力范围的手段。把两台机器连起来，本身并不提供任何保护。

## 开始使用

**Standard [v0.4.0](https://github.com/finogeeks/fintether/releases/tag/v0.4.0)** 已发布。推荐从发布页安装；若你在开发 FinTether，可改为[从源码构建](docs/build-from-source.zh-Hans.md)。

**设备（macOS arm64 或 Linux x64）：**

```sh
VER=0.4.0
curl -fsSL "https://raw.githubusercontent.com/finogeeks/fintether/v${VER}/install.sh" | env FINTETHER_VERSION="${VER}" sh
```

**Linux 上网关（x64 或 arm64）：** 在 [v0.4.0 发布页](https://github.com/finogeeks/fintether/releases/tag/v0.4.0) 下载 `install-gateway.sh` 与 `SHA256SUMS`，核对脚本在 `SHA256SUMS` 中的那一行，阅读脚本后执行 `sudo env FINTETHER_VERSION=0.4.0 sh install-gateway.sh`（生产环境不要用 `curl` 直接管道进 `sh`）。

**Mac 上网关：** 从发布页加载 `fintether-gateway-v0.4.0-linux-amd64.docker.tar` 或 arm64 归档，或从本仓库构建镜像 — [部署网关 § Docker](docs/gateway-setup.zh-Hans.md#在-docker-中运行网关mac)。

### 五个步骤

1. **网关。**以 HTTPS 启动 `fintether-gateway`。然后打开它的本地设置页面一次，选择一个设置密码。这个密码只用来让网关进程开始提供服务。它不是你授予设备、智能体或命令的地方，之后你也不需要用它登录。→ [快速开始](docs/getting-started.zh-Hans.md) · [部署网关](docs/gateway-setup.zh-Hans.md)
2. **智能体登录。**把你的智能体指向 `https://<gateway>/mcp`。智能体会自行注册（OAuth 2.1 + PKCE），并打开网关的登录页面。该页面显示一个一次性登录码，10 分钟内有效。它不是授予工具的页面。仅凭 `client_id` 拿不到令牌。→ [接入智能体](docs/connect-an-agent.zh-Hans.md)
3. **设备访问控制。**在 Mac 或 Linux 电脑上运行 `fintetherd install`。输入网关地址和登录码，然后选择工作区、命名命令或两者都要。这会写入 `access.toml`；每个 `[[allow]]` 条目就是智能体可以调用的一个工具。列出的条目在被调用时运行，包括你不在的时候。其他任何东西都会在设备上被拒绝。如果你选择了工作区，install 会提醒你一次：`in` 是起始目录，不是隔离墙。然后让 `fintetherd connect` 持续运行。→ [Standard 路径 § 设备](docs/standard-path.zh-Hans.md#3-设备)
4. **更多电脑，以及之后的登录。**第二台及以后的电脑：**不要**再发起登录，也不要在那台机器上使用登录码。用智能体的访问令牌调用 `POST /v1/device-binding-codes` 签发绑定码（HTTP 请求——不是 MCP 聊天；MCP 服务器只提供 `list_devices` 和 `call_device_tool`），然后在那台电脑的 `fintetherd install` 中输入绑定码。当 **同一** 智能体需要 **新的 OAuth 会话**（不是新设备）时，在一台已绑定该智能体的电脑上用 `fintetherd approve-signin` 批准。批准后的登录可以访问该智能体的所有设备，每台设备仍受它自己的 `access.toml` 限制。→ [设备与登录](docs/pairing-and-approvals.zh-Hans.md)
5. **开始工作。**让智能体使用一台、几台或每一台设备。它先调用 `list_devices`（列出登记到它名下的每一台设备，包括离线的），再一次对一台设备调用 `call_device_tool`。命令运行期间输出会流式返回；退出码或超时在最后给出。计算机使用调用会在那台电脑上截屏、点击、输入或按键。→ [第一个任务](docs/first-task.md)（英文） · [远程计算机使用](docs/computer-use.md)（英文）

### 安装

| 我想… | 去这里 |
|---|---|
| 让远程智能体截屏、点击、输入或按键 | [远程计算机使用](docs/computer-use.md)（英文） |
| 开始前先看完整流程和命令 | [快速开始](docs/getting-started.zh-Hans.md) |
| 用测试证书在一台电脑上试用全部流程 | [本地试用](docs/standard-quickstart.md)（英文） |
| 在 Linux 服务器上运行网关，或在 Mac 上用 Docker 运行 | [部署网关](docs/gateway-setup.zh-Hans.md) |
| 安装 `fintetherd`、编写 `access.toml`、让它在后台运行 | [fintetherd 使用指南](docs/fintetherd.zh-Hans.md) |
| 详细的 Standard 指南（每个请求和提示） | [Standard 路径](docs/standard-path.zh-Hans.md) |
| 把安装交给在每台机器上工作的 AI 智能体 | [智能体安装概述](docs/agent-setup.md)（英文） |
| 弄懂这些词（来源、绑定码、PKCE…） | [概念与术语](docs/concepts.zh-Hans.md) |

### 智能体

| 我想… | 去这里 |
|---|---|
| 让 Cursor、Codex 或我自己的智能体连接网关 | [接入智能体](docs/connect-an-agent.zh-Hans.md) |
| dsh、Codex、Hermes、OpenCode 和 pi 各自的 MCP 设置 | [编程智能体配置指南](docs/coding-agents.zh-Hans.md) |

### 加固

| 我想… | 去这里 |
|---|---|
| 了解设备上的 FinShield | [FinShield 与 fintetherd](docs/finshield.zh-Hans.md) |

### 维护与开发

| 我想… | 去这里 |
|---|---|
| 更新 fintetherd 或网关 | [更新](docs/updating.zh-Hans.md) · [变更记录](docs/changelog.md) |
| 构建选项和工具链 | [从源码构建](docs/build-from-source.zh-Hans.md) |

## 安全概览

| 控制 | 效果 |
|---|---|
| 加密 | 智能体和设备通过 HTTPS/TLS 连接网关，并校验证书。使用私有 CA 时，设备信任你提供给它的 CA 文件（`FINTETHER_TLS_CA_FILE`）。没有跳过校验的选项。 |
| 设备只能凭一次性码加入 | 智能体登录页面上的登录码，或智能体签发的绑定码。10 分钟内有效，只能使用一次。你在设备上确认智能体 |
| 智能体访问 | OAuth 2.1 + PKCE。每次登录都要在设备上批准，所以仅凭 `client_id` 拿不到令牌。没有有效令牌的调用者会被拒绝 |
| 设备上 | `access.toml`。列出的条目在被调用时运行；未列出的名字会被拒绝，即使网关转发了它们。文件被修改后，在你到终端上批准（`fintetherd approve-access`）之前会被拒绝。`in` 是起始目录；如果用 FinShield（另一个产品）运行设备，命令会被限制在各自的文件夹内 |
| 停止与记录 | 智能体不再等待、绑定被撤销或到达时限时，调用连同它启动的一切都会停止。设备和网关各自保存一份可发现篡改的调用日志，不含命令行和输出 |
| 撤销 | 智能体可以移除一台设备（`POST /v1/device-binds/revoke`）。扩大一台设备允许的范围只能在那台设备上进行 |
| 所有者签名的写入 | 在设备上执行 `fintetherd enroll-owner-grant-key` 之后，除非所有者页面为这一次调用签了名，设备会拒绝写入。密码不能代替这个签名。在登记密钥之前，设备仍接受网关的决定 |
| 工具参数 | 工具参数和结果以明文经过网关。在加密载荷发布之前，网关可以读到它们 |

详情：[安全检查清单](docs/gateway-setup.zh-Hans.md#安全检查清单)、[SECURITY.md](SECURITY.md)。

## 推荐：FinShield

[FinShield](https://github.com/finogeeks/finsafe) 限制 AI 工具在你电脑上能做什么：可以使用哪些文件、程序和网络连接。免费，可选，但强烈建议使用。

FinTether 决定智能体可以在设备上调用*哪些*命令。FinShield 用操作系统级的沙箱限制命令*如何*运行。没有它时，工作区条目的 `in` 只是起始目录。用 `fintetherd connect --execution-backend finsafe` 启动后，命名命令和工作区条目在限制之下运行：只能写入自己的文件夹，接触不到设备的令牌、密钥和允许清单，并且没有网络，除非条目允许。计算机使用条目不受此限制：带上这个参数时，它们返回 `confinement_failed`，并且不会启动。如果 FinShield 无法限制一条测试命令，设备会拒绝启动。这已在 Linux 上测试；macOS 尚未验证。[docs/finshield.zh-Hans.md](docs/finshield.zh-Hans.md) 介绍了如何安装 FinShield、如何用它运行 `fintetherd`，以及有哪些局限。

## 发布状态与平台

FinTether 尚处于 1.0 之前。**Standard v0.4.0** 已发布；生产环境请固定 `FINTETHER_VERSION=0.4.0`。

### 平台

| | Standard v0.4.0 | 尚未支持 / 已知限制 |
|---|---|---|
| **设备**（`fintetherd install`、`connect`、`approve-signin`） | macOS 和 Linux | Windows 尚不属于 Standard |
| **网关** | Linux（x64 或 arm64）。在 Mac 上用 Docker | 没有原生的 macOS 网关二进制，这是有意的设计 |
| **连接** | `fintetherd connect` 运行时的实时会话 | 设备休眠时没有离线队列 |

## 面向运维和开发者

### 哪些是开源的？

| 层级 | 说明 |
|---|---|
| **本仓库（Apache-2.0）** | `fintether-gateway`、`fintetherd`、MCP 和 OAuth 接口、设备允许清单 |
| **可选组件（[FinShield](https://github.com/finogeeks/finsafe)）** | 工具运行的操作系统级隔离；独立产品与许可 |

### 你要运行什么 vs 仓库里有什么

自托管需要**本仓库的两个程序**，从源码构建。其他顶层的 `fintether-*` crate 是库和开发工具。

| 安装 / 运行 | 构建自 | 首次安装可忽略 |
|---|---|---|
| **`fintether-gateway`** | `fintether-server` crate（`src/bin/fintether-gateway.rs`） | 协议、审计、测试 crate（见[开发者指南](docs/developer-guide.md)（英文）） |
| **`fintetherd`** | `fintetherd` crate（依赖 `fintether-agent`、`fintether-runtime` 等） | `fintether-cli`（开发工具）、`fintether-testkit` / `fintether-integration`（测试） |
| **你的 MCP 智能体** | 不在本仓库 | `fintether-agent` 供嵌入方使用，不是你日常用的聊天智能体 |

### 信任与会话流程

设备的出站会话和智能体的 OAuth 2.1 + PKCE 登录是相互独立的，两者都在设备上汇合：设备决定什么可以运行，并由一台设备批准每一次智能体登录。参见[概念文档中的时序图](docs/concepts.zh-Hans.md)。

## 参考文档

| 文档 | 内容 |
|---|---|
| [standard-path.zh-Hans.md](docs/standard-path.zh-Hans.md) | 安装、绑定并调用一台设备 |
| [standard-contract.zh-Hans.md](docs/standard-contract.zh-Hans.md) | 设备允许清单、绑定码和 MCP 行为 |
| [http-api.md](docs/http-api.md) | 网关中的 HTTP 和 MCP 路由（开发者参考，英文） |
| [developer-guide.md](docs/developer-guide.md) | crate、协议、嵌入、测试环境（英文） |
| [production-deployment.md](docs/production-deployment.md) | TLS 变量、数据文件、发布产物（面向维护者，英文） |
| [产品与需求调研](docs/research/README.md) | 带日期的用户调研、证据与建议优先级（英文） |

## 许可

FinTether 采用 [Apache License, Version 2.0](LICENSE)。第三方组件列在 [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md)，项目归属见 [NOTICE](NOTICE)。

**FinShield** 是独立产品，有自己的条款。

---

FinTether 是 Finogeeks 的 [FinAI OS](https://finaios.ai/zh-hans/) 的一部分。
