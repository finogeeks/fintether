[English](README.md) · **简体中文** · [繁體中文](README.zh-Hant.md)

# FinTether：给你的智能体一个遥控器

**智能体运行在云端，你的文件、代码仓库和命令行工具在你自己的电脑上。FinTether 把两者连起来，而且从不在你的家庭或办公网络上开放端口。**

可以把 FinTether 看作给你的 AI 智能体的一个遥控器。通过它，智能体可以调用你某一台电脑上的工具、在那里执行命令，而这些工具和命令几乎可以是任何东西。你来决定它可以调用哪些工具和命令、哪些操作要等你点头才生效，每一次操作都会被记录下来；你还可以在那台电脑上加上 FinShield 来保护它。

| 你可以让智能体做的事 | 会发生什么 |
|---|---|
| **读取文件**（`fs_read`），限于你共享的那个文件夹 | 如果你的策略允许读取，立即执行 |
| **运行你声明过的命令**（例如 `pytest` 或 `make build`） | 如果你把它标记为无害的读取操作，立即执行；否则等待你审批 |
| **写入文件**（`fs_write`），限于你允许的那个文件夹 | 一律等待你在浏览器中点击**批准** |
| 那台电脑上的其他工具和命令 | 你可以把它声明为命令，让智能体在同样的审批规则下调用 |

每一次操作都会记录在网关和设备两边的防篡改日志里。

**举个例子。**一个云端编程智能体修好了一个 bug，但集成测试只能在你办公室的工作站上运行。它通过 FinTether 调用你声明的 `run_tests` 命令，把审批链接交给你，你点击**批准**，测试输出随后返回给智能体。智能体自始至终没有拿到 shell，工作站上的其他东西它也碰不到。

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Works with FinShield](https://img.shields.io/badge/works%20with-FinShield-0a7)](https://finaios.ai/zh-hans/products/finshield/)

https://github.com/user-attachments/assets/bb398df7-f7fa-46fa-a0a5-3e933f0a02b6

*观看 47 秒概览* — 带旁白的动态示意图，用代码和 SVG 绘制（不是生成的图像，也不是客户或用户数据的录屏）。旁白为英文。如果播放器无法加载，可[下载 MP4](docs/media/fintether-explainer.mp4)（[英文字幕](docs/media/fintether-explainer.srt)）。

**下一步：**[了解各个组成部分](#工作原理) · [看第一次成功的任务](docs/first-task.md)（英文） · [开始安装](#开始使用)

## 遥控器在谁手里？

在智能体手里，而上面有什么由你决定。这和 [Claude Code Remote Control](https://code.claude.com/docs/en/remote-control) 这类手机“远程控制”功能方向正好相反：那类功能是**你**用手机去操控某一家厂商的、运行在你电脑上的智能体会话。如果你只需要用手机盯着那个会话，那类功能更简单：你不必自己运行网关。

FinTether 面向的是另一种情况：智能体运行在别处（云端智能体、服务器、另一台笔记本），需要伸手到**你的**电脑上做几件特定的事。任何通过 HTTPS 使用 MCP 的智能体都可以接入，不限模型，经过的是你自己托管的网关。

## 为什么不直接用 SSH、VPN 或隧道？

它们负责把机器连起来；FinTether 负责在连上之后限制智能体能做什么。

| | 给智能体一把 SSH 密钥 | VPN 或隧道 + 你自己的 MCP 服务器 | FinTether |
|---|---|---|---|
| 智能体能接触到什么 | 以该用户身份拿到完整 shell | 你的服务器暴露的一切 | 只有你列出的工具，且限于你选定的文件夹 |
| 写入前是否征求你同意 | 否 | 除非你自己实现 | 一律需要，在浏览器中点击**批准** |
| 按智能体、按设备授权，可撤销 | 按密钥 | 除非你自己实现 | 每个智能体对每台设备一个 OAuth 授权；在所有者页面撤销 |
| 每次调用都有记录 | shell 历史（如果有保留） | 除非你自己实现 | 网关和设备上的哈希链审计日志 |
| 设备所在网络是否需要入站端口 | 通常需要，或者用 VPN | 取决于工具 | 不需要：设备主动向外连接 |

## 工作原理

你不在电脑前，但要做的工作还在家里或办公室的那台电脑上：还没推送的代码仓库、磁盘上的导出文件、只能在本地运行的命令行工具。有了 FinTether，你可以让云端或另一台电脑上的智能体连接到那台电脑，使用上面的文件和工具继续完成工作。前提是那台电脑在线、已与你配对，且该操作获得授权。

一共三个部分，全部由你自己运行：

| 部分 | 是什么 | 运行在哪里 |
|---|---|---|
| **网关**（`fintether-gateway`） | 由你自己运行。智能体调用它，你登录它，设备主动连到它。 | 设备能够访问的任何一台机器。官方二进制适用于 Linux（x64 或 arm64）；在 Mac 上用 Docker 运行（没有原生的 macOS 网关程序）。网关使用自己的 TLS 证书（私有或自签名 CA 即可）。公有域名是可选的。 |
| **设备守护进程**（`fintetherd`） | 在存放文件和工具的电脑上后台运行的程序。它主动**向外**连接你的网关，所以这台电脑的网络上不需要开放任何端口。 | 你希望智能体访问的 Mac（Apple 芯片）或 Linux x86_64 电脑。Windows 情况见[平台支持](#发布状态与平台)。 |
| **你的智能体** | 任何通过 HTTPS 使用 [MCP](https://modelcontextprotocol.io/) 的 AI 智能体：Cursor、Codex、你自己的运行框架。FinTether 不包含聊天应用，也不包含大模型。 | 任何地方：云端、你的笔记本、另一台服务器 |

还有一个人：**你，所有者**。你在网关上设置一个密码，为每台设备配对，决定哪个智能体可以使用哪些工具，并且在设备上写入任何内容之前点击**批准**。

![FinTether 架构：智能体和操作者调用网关；已注册的设备主动外连；策略、审批和允许列表中的工具在设备上运行；可选的 FinShield 执行防护；审计日志分别留在网关和设备本地。](docs/architecture.png)

一次请求的路径：智能体调用你网关的 MCP 地址 → 网关检查智能体的权限，并通过设备主动建立的连接转发请求 → `fintetherd` 检查你本地的策略，在你选定的文件夹内运行允许的工具（可选在 FinShield 中运行），只把结果发回。你允许的读取会立即执行；写入会等待你在浏览器中点击。网关和设备各自在本地磁盘上保存防篡改的审计日志。

## 开始前需要准备

- **一台能运行网关、且设备能够访问的机器。**官方二进制适用于 Linux（x64 或 arm64）；在 Mac 上用 Docker 运行网关。网关使用自己的 TLS 证书（私有或自签名 CA 即可，见 [standard-quickstart](docs/standard-quickstart.md)）。公有域名是可选的。开源版不提供托管网关。
- **设备：**一台 Apple 芯片的 Mac 或一台 Linux x86_64 电脑，智能体工作期间必须在线。如果设备休眠或 `fintetherd connect` 没在运行，这次工具调用会立即失败，没有离线队列。
- **自备智能体和模型。**FinTether 不带聊天界面，也不带大模型。
- **规划好限制。**文件夹、策略、审批和 FinShield 是你收紧智能体能力范围的手段。把两台电脑连起来，本身并不提供任何保护。

## 开始使用

### 五个步骤一览

1. **网关：**在设备能够访问的机器上运行 `fintether-gateway`。网关使用自己的 TLS 证书（私有或自签名 CA 即可）。公有域名是可选的。→ [standard-quickstart](docs/standard-quickstart.md)（本地试用）· [部署网关](docs/gateway-setup.zh-Hans.md)（公网 Linux 服务器）
2. **所有者：**打开网关的一次性设置页面，设置你的所有者密码。→ [部署网关 § 创建所有者账号](docs/gateway-setup.zh-Hans.md#5-创建所有者账号)
3. **设备：**在你的 Mac 或 Linux 电脑上运行 `fintetherd pair`，输入网关地址和所有者页面上生成的配对码，然后让 `fintetherd connect` 带着你想共享的文件夹持续运行。→ [fintetherd](docs/fintetherd.zh-Hans.md)
4. **智能体：**在网关上为智能体登记一次，然后从智能体发起登录，并选择它可以使用的工具。→ [接入智能体](docs/connect-an-agent.zh-Hans.md)
5. **开始工作：**智能体读取你允许的文件，写入前先征求你的同意。→ [配对与审批](docs/pairing-and-approvals.zh-Hans.md)

请从发布 tag 安装，不要用 `main`，并在运行前先读一遍脚本：

```sh
# 设备（Apple 芯片的 Mac，或 Linux x86_64）
curl -fsSLO https://raw.githubusercontent.com/finogeeks/fintether/v0.1.2/install.sh
env FINTETHER_VERSION=0.1.2 sh install.sh

# 网关（Linux 机器，root 权限）
curl -fsSLO https://raw.githubusercontent.com/finogeeks/fintether/v0.1.2/install-gateway.sh
sudo FINTETHER_VERSION=0.1.2 sh install-gateway.sh
```

- **运维（推荐）：**上面的发行版安装脚本与[智能体安装概述](docs/agent-setup.md)（英文）。无需 Rust。
- **跟着文档走：**[快速开始](docs/getting-started.zh-Hans.md)。
- **贡献者 / 嵌入方：**[开发者指南](docs/developer-guide.md) · [从源码构建](docs/build-from-source.zh-Hans.md)。

### 安装

| 我想… | 去这里 |
|---|---|
| **把安装交给智能体**（无需 Rust；网关与设备两台机器） | [智能体安装概述](docs/agent-setup.md)（英文）· 技能：[网关](skills/fintether-gateway-setup/SKILL.md) · [设备](skills/fintetherd-setup/SKILL.md)（**v0.1.2** tag 已含技能；二进制与安装脚本固定 `v0.1.2`） |
| 先弄懂这些词（owner origin、TLS 证书、配对、PKCE…） | [概念与术语](docs/concepts.zh-Hans.md) |
| 开始前先看完整流程 | [快速开始](docs/getting-started.zh-Hans.md) |
| 在设备上读取一个示例文件 | [第一次成功的任务](docs/first-task.md)（英文） |
| 可选单机试用（仅 Linux x64 二进制） | [快速开始 → 先在一台电脑上试用](docs/getting-started.zh-Hans.md#先在一台电脑上试用) |
| 在公网 Linux 服务器上部署网关，并配置域名和 TLS 证书 | [部署网关](docs/gateway-setup.zh-Hans.md) |
| 可选：用 Docker 运行标准模式网关（从本仓库构建；不是主要安装方式） | [packaging/gateway/README.md](packaging/gateway/README.md) |
| 在设备上安装并运行 `fintetherd`，弄懂每个参数 | [fintetherd 使用指南](docs/fintetherd.zh-Hans.md) |
| 允许设备连接我的网关，审批智能体的操作 | [配对与审批](docs/pairing-and-approvals.zh-Hans.md) |

### 接入智能体

| 我想… | 去这里 |
|---|---|
| 让 Cursor、Codex 或我自己的智能体连接网关 | [接入智能体](docs/connect-an-agent.zh-Hans.md) |
| 为 dsh、Codex、Hermes、OpenCode 或 pi 配置 FinTether | [编程智能体配置指南](docs/coding-agents.zh-Hans.md) |

### 加固

| 我想… | 去这里 |
|---|---|
| 在设备上加上 FinShield | [与 fintetherd 一起使用 FinShield](docs/finshield.zh-Hans.md) |

### 维护与开发

| 我想… | 去这里 |
|---|---|
| 更新 fintetherd 或网关 | [更新](docs/updating.zh-Hans.md) |
| 从源码编译（**仅供开发者**，非智能体路径） | [从源码构建（进阶）](docs/build-from-source.zh-Hans.md) |

## 安全概览

| 控制 | 效果 |
|---|---|
| 加密 | 智能体、浏览器和设备都通过 HTTPS/TLS 连接网关。设备在配对时还会记住（“固定”）你网关的身份。 |
| 设备只能凭你的配对码加入 | 所有者页面生成的一次性配对码，15 分钟内有效，并需在设备上确认 |
| 智能体访问 | OAuth 2.1 + PKCE。每个智能体只获得你在授权页面上填写的那些工具，且只针对一台设备。随时可撤销。 |
| 写入 | 一律等待你在浏览器中点击**批准** |
| 设备上 | 你的 `policy.json`、你指定的文件夹、可选的 FinShield |
| 记录 | 网关和设备上都有哈希链审计日志；用 `fintether-cli audit-verify` 校验 |

详情：[安全检查清单](docs/gateway-setup.zh-Hans.md#安全检查清单)、[SECURITY.md](SECURITY.md)。

## 推荐：与 FinShield 一起运行

[FinShield](https://finaios.ai/zh-hans/products/finshield/) 限制 AI 工具在你电脑上能做什么：可以使用哪些文件、程序和网络连接。免费下载，可选，但强烈建议使用。

FinTether 让智能体使用你电脑上的工具和命令；FinShield 用操作系统级的隔离约束这些工具*如何*运行。开启 FinShield 后端后，如果 FinShield 缺失或损坏，`fintetherd` 会拒绝运行工具，而不是在没有防护的情况下运行。

| | 内置后端（默认） | 使用 FinShield |
|---|---|---|
| 工具如何运行 | 只能在你选定的文件夹内；写入需要你批准。不是加固的沙箱。 | 每次工具运行都包在 FinShield 的系统级隔离里 |
| 防护缺失时 | 不适用 | 失败即关闭：工具不会运行 |
| 安装 | 无需额外安装 | 安装 FinShield，然后在 `fintetherd connect` 加上 `--execution-backend finsafe` |

分步说明：[docs/finshield.zh-Hans.md](docs/finshield.zh-Hans.md)。

## 发布状态与平台

FinTether 尚处于 1.0 之前。最新发布是 **v0.1.2**，在 [Releases 页面](https://github.com/finogeeks/fintether/releases)，附 `SHA256SUMS`。下载的程序**未签名**，macOS 第一次运行时会出现 Gatekeeper 警告（[fintetherd 指南](docs/fintetherd.zh-Hans.md#macos允许运行未签名的程序)说明了如何放行）。首次安装请使用上面带 tag 的安装脚本与智能体技能，不要从源码编译。

### v0.1.2 一览

| | 当前支持 | 尚未支持 / 已知限制 |
|---|---|---|
| **设备** | macOS（Apple 芯片）、Linux x86_64 | Windows x64：`fintetherd` 二进制以发行 zip 提供，但尚不支持引导式 `pair` / `connect`，首次安装请使用 Mac 或 Linux 设备。不支持 Linux arm64 设备和 Intel Mac。 |
| **网关** | Linux x64 / arm64 发行包 | 无 macOS 网关二进制 |
| **连接** | `fintetherd connect` 运行时的实时会话 | 设备休眠时无离线工具调用队列 |
| **信任** | [Releases](https://github.com/finogeeks/fintether/releases) 提供 `SHA256SUMS` | 二进制未签名（macOS 首次需处理 Gatekeeper） |

## 面向运维和开发者

### 哪些是开源的？

| 层级 | 说明 |
|---|---|
| **本仓库（Apache-2.0）** | `fintether-gateway`、`fintetherd`、MCP/OAuth 操作界面、内置执行后端、哈希链审计 |
| **可选组件（[FinShield](docs/finshield.zh-Hans.md)）** | 工具运行的操作系统级隔离；独立产品与许可 |
| **参考 / 生态** | [FinClaw 参考 harness](docs/agent-harnesses.md) — 自托管不必安装 |
| **商业版** | [FinTether Enterprise](docs/editions.md) |

### 你要运行什么 vs 仓库里有什么

自托管只需要**本仓库的两个程序**（发行版二进制或安装脚本）。其他顶层的 `fintether-*` crate 是库和开发工具。

| 安装 / 运行 | 构建自 | 首次安装可忽略 |
|---|---|---|
| **`fintether-gateway`** | `fintether-server` crate（`src/bin/fintether-gateway.rs`） | 协议、审计、测试 crate（见[开发者指南](docs/developer-guide.md)） |
| **`fintetherd`** | `fintetherd` crate（依赖 `fintether-agent`、`fintether-runtime` 等） | `fintether-cli`（审计校验与开发运维）、`fintether-testkit` / `fintether-integration`（测试） |
| **你的 MCP 智能体** | 不在本仓库 | `fintether-agent` 供嵌入方使用，不是你日常用的聊天智能体 |

### 信任与会话流程

设备**配对**与持续的**出站 WebSocket**独立于智能体的 **OAuth 2.1 + PKCE**。参见[概念文档中的时序图](docs/concepts.md#two-trust-paths)。

## 参考文档

| 文档 | 内容 |
|---|---|
| [http-api.md](docs/http-api.md) | 所有 HTTP 和 MCP 路由及其鉴权方式（英文） |
| [developer-guide.md](docs/developer-guide.md) | crate、协议、`tools.toml`、嵌入、测试环境（英文） |
| [coding-agents.zh-Hans.md](docs/coding-agents.zh-Hans.md) | dsh、Codex、Hermes、OpenCode、pi 的已测试 MCP 配置 |
| [agent-harnesses.md](docs/agent-harnesses.md) | FinClaw 参考实现与旧版令牌模式（英文） |
| [workspace-execution.md](docs/workspace-execution.md) · [environment-preparation.md](docs/environment-preparation.md) | 通过 MCP 管理工作区与运行环境（英文） |
| [production-deployment.md](docs/production-deployment.md) | 审计文件、策略重载、发布产物（英文） |
| [产品与需求调研](docs/research/README.md) | 带日期的用户调研、证据与建议优先级（英文） |

## 版本

本仓库是 **FinTether**，以 Apache-2.0 开源。**FinTether Enterprise** 是商业版本。详见 [editions.md](docs/editions.md) 与 [finaios.ai](https://finaios.ai/zh-hans/products/fintether/enterprise/)。

## 许可

FinTether 采用 [Apache License, Version 2.0](LICENSE)。第三方组件列在 [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md)，项目归属见 [NOTICE](NOTICE)。

**FinShield** 和 **FinClaw** 是独立产品，各有自己的条款；安装脚本只会获取你选择安装的、已钉住版本的二进制。

---

FinTether 是 Finogeeks 的 [FinAI OS](https://finaios.ai/zh-hans/) 的一部分。
