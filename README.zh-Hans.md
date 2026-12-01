[English](README.md) · **简体中文** · [繁體中文](README.zh-Hant.md)

# FinTether

## 把云端或一台电脑上的智能体，连接到另一台电脑上的数据与工具——安全由你掌控。

智能体可以运行在云端，也可以运行在一台电脑上。文件和工具在你掌控的另一台电脑上。哪些工具可用、什么需要你审批、记录什么，都由你决定。

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Works with FinShield](https://img.shields.io/badge/works%20with-FinShield-0a7)](https://finaios.ai/zh-hans/products/finshield/)

将 FinTether 与 **[FinShield](docs/finshield.zh-Hans.md)** 搭配，为每台设备上的 AI 工具加上一道安全护卫。可选，但强烈建议使用。

https://github.com/user-attachments/assets/bb398df7-f7fa-46fa-a0a5-3e933f0a02b6

*观看 47 秒概览* — 带旁白的动态示意图，用代码和 SVG 绘制（不是生成的图像，也不是客户或用户数据的录屏）。旁白为英文。如果播放器无法加载，可[下载 MP4](docs/media/fintether-explainer.mp4)（[英文字幕](docs/media/fintether-explainer.srt)）。

## 一分钟了解 FinTether

合上笔记本，云端的智能体仍可以继续工作——整理邮件、调用 API、更新工单。许多实际工作仍留在另一台电脑上：还没推送的代码仓库、磁盘上的导出文件、只能在本地运行的命令行工具。FinTether 就是这座桥：当那台电脑在线、已与你配对并获得授权时，智能体可以使用它上面的文件和工具，而无需在你的家庭或办公网络上开放入站端口。

一共三个部分，全部由你自己运行：

| 部分 | 是什么 | 运行在哪里 |
|---|---|---|
| **网关**（`fintether-gateway`） | 你自己的一台小服务器。智能体调用它，你登录它，设备主动连到它。 | 一台有公网 HTTPS 地址的服务器或云主机 |
| **设备守护进程**（`fintetherd`） | 在存放文件和工具的电脑上后台运行的程序。它主动**向外**连接你的网关，所以这台电脑的网络上不需要开放任何端口。 | 你希望智能体访问的 Mac 或 Linux 电脑 |
| **你的智能体** | 任何通过 HTTPS 使用 [MCP](https://modelcontextprotocol.io/) 的 AI 智能体：Cursor、Codex、你自己的运行框架。FinTether 不包含聊天应用，也不包含大模型。 | 任何地方：云端、你的笔记本、另一台服务器 |

还有一个人：**你，所有者**。你在网关上设置一个密码，为每台设备配对，决定哪个智能体可以使用哪些工具，并且在设备上写入任何内容之前点击**批准**。

## 架构

![FinTether 架构：智能体和操作者调用网关；已注册的设备主动外连；策略、审批和允许列表中的工具在设备上运行；可选的 FinShield 执行防护；审计日志分别留在网关和设备本地。](docs/architecture.png)

一次请求的路径：智能体调用你网关的 MCP 地址 → 网关检查智能体的权限，并通过设备主动建立的连接转发请求 → `fintetherd` 检查你本地的策略，在你选定的文件夹内运行允许的工具（可选在 FinShield 中运行），只把结果发回。你允许的读取会立即执行；写入会等待你在浏览器中点击。网关和设备各自在本地磁盘上保存防篡改的审计日志。

## 开始使用

| 我想… | 去这里 |
|---|---|
| 先弄懂这些词（owner origin、TLS 证书、配对、PKCE…） | [概念与术语](docs/concepts.zh-Hans.md) |
| 开始前先看完整流程 | [快速开始](docs/getting-started.zh-Hans.md) |
| 先在一台 Linux 或 Mac 电脑上把所有部分跑一遍（约 15 分钟） | [快速开始 → 先在一台电脑上试用](docs/getting-started.zh-Hans.md#先在一台电脑上试用) |
| 在云服务器上部署真正的网关，并配置 TLS 证书 | [部署网关](docs/gateway-setup.zh-Hans.md) |
| 在设备上安装并运行 `fintetherd`，弄懂每个参数 | [fintetherd 使用指南](docs/fintetherd.zh-Hans.md) |
| 允许设备连接我的网关，审批智能体的操作 | [配对与审批](docs/pairing-and-approvals.zh-Hans.md) |
| 让 Cursor、Codex 或我自己的智能体连接网关 | [接入智能体](docs/connect-an-agent.zh-Hans.md) |
| 在设备上加上 FinShield | [与 fintetherd 一起使用 FinShield](docs/finshield.zh-Hans.md) |
| 更新 fintetherd 或网关 | [更新](docs/updating.zh-Hans.md) |
| 从源码编译 | [从源码构建（进阶）](docs/build-from-source.zh-Hans.md) |

### 五个步骤一览

1. **网关：**把 `fintether-gateway` 放到一台有域名和 TLS 证书的服务器上（例如免费的 Let's Encrypt 证书）。→ [部署网关](docs/gateway-setup.zh-Hans.md)
2. **所有者：**打开网关的一次性设置页面，设置你的所有者密码。→ [部署网关 § 创建所有者账号](docs/gateway-setup.zh-Hans.md#5-创建所有者账号)
3. **设备：**在你的 Mac 或 Linux 电脑上运行 `fintetherd pair`，输入网关地址和所有者页面上生成的配对码，然后让 `fintetherd connect` 带着你想共享的文件夹持续运行。→ [fintetherd](docs/fintetherd.zh-Hans.md)
4. **智能体：**在网关上为智能体登记一次，然后从智能体发起登录，并选择它可以使用的工具。→ [接入智能体](docs/connect-an-agent.zh-Hans.md)
5. **开始工作：**智能体读取你允许的文件，写入前先征求你的同意。→ [配对与审批](docs/pairing-and-approvals.zh-Hans.md)

## 推荐：与 FinShield 一起运行

[FinShield](https://finaios.ai/zh-hans/products/finshield/) 限制 AI 工具在你电脑上能做什么：可以使用哪些文件、程序和网络连接。免费下载。

FinTether 决定智能体可以在设备上调用*哪些*工具；FinShield 用操作系统级的隔离约束这些工具*如何*运行。开启 FinShield 后端后，如果 FinShield 缺失或损坏，`fintetherd` 会拒绝运行工具，而不是在没有防护的情况下运行。

| | 内置后端（默认） | 使用 FinShield |
|---|---|---|
| 工具如何运行 | 只能在你选定的文件夹内；写入需要你批准。不是加固的沙箱。 | 每次工具运行都包在 FinShield 的系统级隔离里 |
| 防护缺失时 | 不适用 | 失败即关闭：工具不会运行 |
| 安装 | 无需额外安装 | 安装 FinShield，然后在 `fintetherd connect` 加上 `--execution-backend finsafe` |

分步说明：[docs/finshield.zh-Hans.md](docs/finshield.zh-Hans.md)。

## 开始前需要知道

- **智能体和模型需自备。**FinTether 不带聊天界面，也不带大模型。
- **设备必须在线。**如果设备休眠或 `fintetherd connect` 没在运行，这次工具调用会立即失败，没有离线队列。智能体的其他工作不受影响。
- **限制由你来设计。**文件夹、策略、审批和 FinShield 是你收紧智能体能力范围的手段。把两台电脑连起来，本身并不提供任何保护。
- **目前支持的平台：**设备守护进程支持 **macOS（Apple 芯片）** 和 **Linux**。Windows 设备支持正在开发中，暂不可用。网关运行在 Linux 服务器上（本地试用也可以用 macOS）。
- **发布状态：**FinTether 尚处于 1.0 之前，第一个可下载版本正在准备中。下载的程序**未签名**，macOS 第一次运行时会出现 Gatekeeper 警告（[fintetherd 指南](docs/fintetherd.zh-Hans.md#macos允许运行未签名的程序)说明了如何放行）。在版本发布之前，请[从源码构建](docs/build-from-source.zh-Hans.md)。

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

## 参考文档

| 文档 | 内容 |
|---|---|
| [http-api.md](docs/http-api.md) | 所有 HTTP 和 MCP 路由及其鉴权方式（英文） |
| [developer-guide.md](docs/developer-guide.md) | crate、协议、`tools.toml`、嵌入、测试环境（英文） |
| [agent-harnesses.md](docs/agent-harnesses.md) | FinClaw 参考实现与旧版令牌模式（英文） |
| [workspace-execution.md](docs/workspace-execution.md) · [environment-preparation.md](docs/environment-preparation.md) | 通过 MCP 管理工作区与运行环境（英文） |
| [production-deployment.md](docs/production-deployment.md) | 审计文件、策略重载、发布产物（英文） |

## 版本

本仓库是 **FinTether**，以 Apache-2.0 开源。**FinTether Enterprise** 是商业版本。详见 [finaios.ai](https://finaios.ai/zh-hans/products/fintether/enterprise/)。

## 许可

FinTether 采用 [Apache License, Version 2.0](LICENSE)。第三方组件列在 [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md)，项目归属见 [NOTICE](NOTICE)。

**FinShield** 和 **FinClaw** 是独立产品，各有自己的条款；安装脚本只会获取你选择安装的、已钉住版本的二进制。

---

FinTether 是 Finogeeks 的 [FinAI OS](https://finaios.ai/zh-hans/) 的一部分。
