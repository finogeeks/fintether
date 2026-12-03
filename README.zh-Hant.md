[English](README.md) · [简体中文](README.zh-Hans.md) · **繁體中文**

# FinTether - 给您的AI代理一个遥控器

## 把雲端或一台電腦上的 AI 代理，連接到另一台電腦上的資料與工具——安全由你掌控。

AI 代理可以執行在雲端，也可以執行在一臺電腦上。檔案和工具在你掌控的另一臺電腦上。哪些工具可用、什麼需要你審批、記錄什麼，都由你決定。

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Works with FinShield](https://img.shields.io/badge/works%20with-FinShield-0a7)](https://finaios.ai/zh-hant/products/finshield/)

將 FinTether 與 **[FinShield](docs/finshield.zh-Hans.md)** 搭配，為每臺裝置上的 AI 工具加上一道安全護衛。可選，但強烈建議使用。

https://github.com/user-attachments/assets/bb398df7-f7fa-46fa-a0a5-3e933f0a02b6

*觀看 47 秒概覽* — 帶旁白的動態示意圖，用程式碼和 SVG 繪製（不是生成的影象，也不是客戶或使用者資料的錄屏）。旁白為英文。如果播放器無法載入，可[下載 MP4](docs/media/fintether-explainer.mp4)（[英文字幕](docs/media/fintether-explainer.srt)）。

## 一分鐘瞭解 FinTether

你不在電腦前，但要做的工作還在家裡或辦公室的那臺電腦上：還沒推送的程式碼倉庫、磁碟上的匯出檔案、只能在本地執行的命令列工具。有了 FinTether，你可以讓雲端或另一臺電腦上的 AI 代理連接到那臺電腦，使用上面的檔案和工具繼續完成工作。前提是那臺電腦線上、已與你配對，且該操作獲得授權；整個過程無需在你的家庭或辦公網路上開放入站埠。

一共三個部分，全部由你自己執行：

| 部分 | 是什麼 | 執行在哪裡 |
|---|---|---|
| **閘道器**（`fintether-gateway`） | 你自己的一臺小伺服器。AI 代理呼叫它，你登入它，裝置主動連到它。 | 一臺有公網 HTTPS 地址的伺服器或雲主機 |
| **裝置守護程序**（`fintetherd`） | 在存放檔案和工具的電腦上後臺執行的程式。它主動**向外**連線你的閘道器，所以這臺電腦的網路上不需要開放任何埠。 | 你希望AI 代理訪問的 Mac 或 Linux 電腦 |
| **你的AI 代理** | 任何透過 HTTPS 使用 [MCP](https://modelcontextprotocol.io/) 的 AI 代理：Cursor、Codex、你自己的執行框架。FinTether 不包含聊天應用，也不包含大模型。 | 任何地方：雲端、你的筆記本、另一臺伺服器 |

還有一個人：**你，所有者**。你在閘道器上設定一個密碼，為每臺裝置配對，決定哪個AI 代理可以使用哪些工具，並且在裝置上寫入任何內容之前點選**批准**。

## 哪些是開源的？

| 層級 | 說明 |
|---|---|
| **本倉庫（Apache-2.0）** | `fintether-gateway`、`fintetherd`、MCP/OAuth 操作介面、內建執行後端、雜湊鏈稽核 |
| **可選元件（[FinShield](docs/finshield.zh-Hans.md)）** | 工具執行的作業系統級隔離；獨立產品與授權 |
| **參考 / 生態** | [FinClaw 參考 harness](docs/agent-harnesses.md) — 自架不必安裝 |
| **商業版** | [FinTether Enterprise](docs/editions.md) |

## 架構

![FinTether 架構：AI 代理和操作者呼叫閘道器；已註冊的裝置主動外連；策略、審批和允許列表中的工具在裝置上執行；可選的 FinShield 執行防護；審計日誌分別留在閘道器和裝置本地。](docs/architecture.png)

一次請求的路徑：AI 代理呼叫你閘道器的 MCP 地址 → 閘道器檢查AI 代理的許可權，並透過裝置主動建立的連線轉發請求 → `fintetherd` 檢查你本地的策略，在你選定的資料夾內執行允許的工具（可選在 FinShield 中執行），只把結果發回。你允許的讀取會立即執行；寫入會等待你在瀏覽器中點選。閘道器和裝置各自在本地磁碟上儲存防篡改的審計日誌。

### 你要執行什麼 vs 倉庫裡有什麼

自架只需要**本倉庫的兩個程式**（發行版二進位或安裝腳本）。其他頂層的 `fintether-*` crate 是函式庫與開發工具。

| 安裝 / 執行 | 構建自 | 首次安裝可忽略 |
|---|---|---|
| **`fintether-gateway`** | `fintether-server` crate（`src/bin/fintether-gateway.rs`） | 協定、稽核、測試 crate（見[開發者指南](docs/developer-guide.md)） |
| **`fintetherd`** | `fintetherd` crate（依賴 `fintether-agent`、`fintether-runtime` 等） | `fintether-cli`（稽核校驗與開發運維）、`fintether-testkit` / `fintether-integration`（測試） |
| **你的 MCP AI 代理** | 不在本倉庫 | `fintether-agent` 供嵌入方使用，不是你日常用的聊天 AI 代理 |

### 信任與會話流程

裝置**配對**與持續的**出站 WebSocket** 獨立於 AI 代理的 **OAuth 2.1 + PKCE**。參見[概念文件中的時序圖](docs/concepts.md#two-trust-paths)。

### 五個步驟一覽

1. **閘道器：**把 `fintether-gateway` 放到一臺有域名和 TLS 證書的伺服器上（例如免費的 Let's Encrypt 證書）。→ [部署閘道器](docs/gateway-setup.zh-Hans.md)
2. **所有者：**開啟閘道器的一次性設定頁面，設定你的所有者密碼。→ [部署閘道器 § 建立所有者賬號](docs/gateway-setup.zh-Hans.md#5-创建所有者账号)
3. **裝置：**在你的 Mac 或 Linux 電腦上執行 `fintetherd pair`，輸入閘道器地址和所有者頁面上生成的配對碼，然後讓 `fintetherd connect` 帶著你想共享的資料夾持續執行。→ [fintetherd](docs/fintetherd.zh-Hans.md)
4. **AI 代理：**在閘道器上為AI 代理登記一次，然後從AI 代理發起登入，並選擇它可以使用的工具。→ [接入AI 代理](docs/connect-an-agent.zh-Hans.md)
5. **開始工作：**AI 代理讀取你允許的檔案，寫入前先徵求你的同意。→ [配對與審批](docs/pairing-and-approvals.zh-Hans.md)

### v0.1.1 一覽

| | 目前支援 | 尚未支援 / 已知限制 |
|---|---|---|
| **裝置** | macOS（Apple 晶片）、Linux x86_64 | Windows 裝置守護程序 |
| **閘道器** | Linux x64 / arm64 發行包 | v0.1.1 無 macOS 閘道器二進位 |
| **連線** | `fintetherd connect` 執行時的即時會話 | 裝置休眠時無離線工具呼叫佇列 |
| **信任** | [Releases](https://github.com/finogeeks/fintether/releases) 提供 `SHA256SUMS` | 二進位未簽名（macOS 首次需處理 Gatekeeper） |

## 開始使用

- **運維（推薦）：**發行版 `install.sh` / `install-gateway.sh` 與[智慧代理安裝概述](docs/agent-setup.md) — 無需 Rust。
- **跟著文件走：**[快速開始](docs/getting-started.zh-Hans.md)。
- **貢獻者 / 嵌入方：**[開發者指南](docs/developer-guide.md) · [從原始碼構建](docs/build-from-source.zh-Hans.md)。

### 安裝

| 我想… | 去這裡 |
|---|---|
| **把安裝交給智慧代理**（無需 Rust；閘道器與裝置兩台機器） | [智慧代理安裝概述](docs/agent-setup.md)（英文）· 技能：[閘道器](skills/fintether-gateway-setup/SKILL.md) · [裝置](skills/fintetherd-setup/SKILL.md)（**v0.1.1** tag 已含技能；二進制與安裝腳本固定 `v0.1.1`） |
| 先弄懂這些詞（owner origin、TLS 證書、配對、PKCE…） | [概念與術語](docs/concepts.zh-Hans.md) |
| 開始前先看完整流程 | [快速開始](docs/getting-started.zh-Hans.md) |
| 可選單機試用（僅 Linux x64 二進制） | [快速開始 → 先在一臺電腦上試用](docs/getting-started.zh-Hans.md#先在一台电脑上试用) |
| 在雲伺服器上部署真正的閘道器，並配置 TLS 證書 | [部署閘道器](docs/gateway-setup.zh-Hans.md) |
| 在裝置上安裝並執行 `fintetherd`，弄懂每個引數 | [fintetherd 使用指南](docs/fintetherd.zh-Hans.md) |
| 允許裝置連線我的閘道器，審批AI 代理的操作 | [配對與審批](docs/pairing-and-approvals.zh-Hans.md) |

### 接入 AI 代理

| 我想… | 去這裡 |
|---|---|
| 讓 Cursor、Codex 或我自己的 AI 代理連線閘道器 | [接入AI 代理](docs/connect-an-agent.zh-Hans.md) |

### 加固

| 我想… | 去這裡 |
|---|---|
| 在裝置上加上 FinShield | [與 fintetherd 一起使用 FinShield](docs/finshield.zh-Hans.md) |

### 維護與開發

| 我想… | 去這裡 |
|---|---|
| 更新 fintetherd 或閘道器 | [更新](docs/updating.zh-Hans.md) |
| 從原始碼編譯（**僅供開發者**，非智慧代理路徑） | [從原始碼構建（進階）](docs/build-from-source.zh-Hans.md) |

## 推薦：與 FinShield 一起執行

[FinShield](https://finaios.ai/zh-hant/products/finshield/) 限制 AI 工具在你電腦上能做什麼：可以使用哪些檔案、程式和網路連線。免費下載。

FinTether 決定AI 代理可以在裝置上呼叫*哪些*工具；FinShield 用作業系統級的隔離約束這些工具*如何*執行。開啟 FinShield 後端後，如果 FinShield 缺失或損壞，`fintetherd` 會拒絕執行工具，而不是在沒有防護的情況下執行。

| | 內建後端（預設） | 使用 FinShield |
|---|---|---|
| 工具如何執行 | 只能在你選定的資料夾內；寫入需要你批准。不是加固的沙箱。 | 每次工具執行都包在 FinShield 的系統級隔離裡 |
| 防護缺失時 | 不適用 | 失敗即關閉：工具不會執行 |
| 安裝 | 無需額外安裝 | 安裝 FinShield，然後在 `fintetherd connect` 加上 `--execution-backend finsafe` |

分步說明：[docs/finshield.zh-Hans.md](docs/finshield.zh-Hans.md)。

## 開始前需要知道

- **AI 代理和模型需自備。**FinTether 不帶聊天介面，也不帶大模型。
- **裝置必須線上。**如果裝置休眠或 `fintetherd connect` 沒在執行，這次工具呼叫會立即失敗，沒有離線佇列。AI 代理的其他工作不受影響。
- **限制由你來設計。**資料夾、策略、審批和 FinShield 是你收緊AI 代理能力範圍的手段。把兩臺電腦連起來，本身並不提供任何保護。
- **目前支援的平臺：**裝置守護程序支援 **macOS（Apple 晶片）**、**Linux x86_64** 和 **Windows x64**（發行 zip）。生產閘道器執行在 **Linux x64 或 arm64**；v0.1.1 無 macOS 閘道器二進位。詳情見上文 **v0.1.1 一覽**。
- **釋出狀態：**FinTether 尚處於 1.0 之前。最新釋出是 **v0.1.1**，在 [Releases 頁面](https://github.com/finogeeks/fintether/releases)，附 `SHA256SUMS`。下載的程式**未簽名**，macOS 第一次執行時會出現 Gatekeeper 警告（[fintetherd 指南](docs/fintetherd.zh-Hans.md#macos允许运行未签名的程序)說明了如何放行）。首次安裝請使用帶 tag 的 `install.sh` / `install-gateway.sh` 與 [agent-setup.md](docs/agent-setup.md) 中的技能，不要從原始碼構建。第一次讀取裝置檔案見 [first-task.md](docs/first-task.md)（英文）。

## 安全概覽

| 控制 | 效果 |
|---|---|
| 加密 | AI 代理、瀏覽器和裝置都透過 HTTPS/TLS 連線閘道器。裝置在配對時還會記住（“固定”）你閘道器的身份。 |
| 裝置只能憑你的配對碼加入 | 所有者頁面生成的一次性配對碼，15 分鐘內有效，並需在裝置上確認 |
| AI 代理訪問 | OAuth 2.1 + PKCE。每個AI 代理只獲得你在授權頁面上填寫的那些工具，且只針對一臺裝置。隨時可撤銷。 |
| 寫入 | 一律等待你在瀏覽器中點選**批准** |
| 裝置上 | 你的 `policy.json`、你指定的資料夾、可選的 FinShield |
| 記錄 | 閘道器和裝置上都有雜湊鏈審計日誌；用 `fintether-cli audit-verify` 校驗 |

詳情：[安全檢查清單](docs/gateway-setup.zh-Hans.md#安全检查清单)、[SECURITY.md](SECURITY.md)。

## 參考文件

| 文件 | 內容 |
|---|---|
| [http-api.md](docs/http-api.md) | 所有 HTTP 和 MCP 路由及其鑑權方式（英文） |
| [developer-guide.md](docs/developer-guide.md) | crate、協議、`tools.toml`、嵌入、測試環境（英文） |
| [agent-harnesses.md](docs/agent-harnesses.md) | FinClaw 參考實現與舊版令牌模式（英文） |
| [workspace-execution.md](docs/workspace-execution.md) · [environment-preparation.md](docs/environment-preparation.md) | 透過 MCP 管理工作區與執行環境（英文） |
| [production-deployment.md](docs/production-deployment.md) | 審計檔案、策略重載、釋出產物（英文） |

## 版本

本倉庫是 **FinTether**，以 Apache-2.0 開源。**FinTether Enterprise** 是商業版本。詳見 [editions.md](docs/editions.md) 與 [finaios.ai](https://finaios.ai/zh-hant/products/fintether/enterprise/)。

## 許可

FinTether 採用 [Apache License, Version 2.0](LICENSE)。第三方元件列在 [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md)，專案歸屬見 [NOTICE](NOTICE)。

**FinShield** 和 **FinClaw** 是獨立產品，各有自己的條款；安裝指令碼只會獲取你選擇安裝的、已釘住版本的二進位制。

---

FinTether 是 Finogeeks 的 [FinAI OS](https://finaios.ai/zh-hant/) 的一部分。
