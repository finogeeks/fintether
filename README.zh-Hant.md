[English](README.md) · [简体中文](README.zh-Hans.md) · **繁體中文**

# FinTether：給你的 AI 代理一個遙控器

**AI 代理執行在雲端，你的檔案、程式碼倉庫和命令列工具在你自己的電腦上。FinTether 把兩者連起來，而且從不在你的家庭或辦公網路上開放連接埠。**

可以把 FinTether 看作給你的 AI 代理的一個遙控器。透過它，AI 代理可以呼叫你某一臺電腦上的工具、在那裡執行命令，而這些工具和命令幾乎可以是任何東西。你來決定它可以呼叫哪些工具和命令、哪些操作要等你點頭才生效，每一次操作都會被記錄下來；你還可以在那臺電腦上加上 FinShield 來保護它。

| 你可以讓 AI 代理做的事 | 會發生什麼 |
|---|---|
| **讀取檔案**（`fs_read`），限於你共享的那個資料夾 | 如果你的策略允許讀取，立即執行 |
| **執行你宣告過的命令**（例如 `pytest` 或 `make build`） | 如果你把它標記為無害的讀取操作，立即執行；否則等待你審批 |
| **寫入檔案**（`fs_write`），限於你允許的那個資料夾 | 一律等待你在瀏覽器中點選**批准** |
| 那臺電腦上的其他工具和命令 | 你可以把它宣告為命令，讓 AI 代理在同樣的審批規則下呼叫 |

每一次操作都會記錄在閘道器和裝置兩邊的防篡改日誌裡。

**舉個例子。**一個雲端程式設計 AI 代理修好了一個 bug，但整合測試只能在你辦公室的工作站上執行。它透過 FinTether 呼叫你宣告的 `run_tests` 命令，把審批連結交給你，你點選**批准**，測試輸出隨後回傳給 AI 代理。AI 代理自始至終沒有拿到 shell，工作站上的其他東西它也碰不到。

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Works with FinShield](https://img.shields.io/badge/works%20with-FinShield-0a7)](https://finaios.ai/zh-hant/products/finshield/)

https://github.com/user-attachments/assets/bb398df7-f7fa-46fa-a0a5-3e933f0a02b6

*觀看 47 秒概覽* — 帶旁白的動態示意圖，用程式碼和 SVG 繪製（不是生成的影像，也不是客戶或使用者資料的錄影）。旁白為英文。如果播放器無法載入，可[下載 MP4](docs/media/fintether-explainer.mp4)（[英文字幕](docs/media/fintether-explainer.srt)）。

**下一步：**[瞭解各個組成部分](#運作方式) · [看第一次成功的任務](docs/first-task.md)（英文） · [開始安裝](#開始使用)

## 遙控器在誰手裡？

在 AI 代理手裡，而上面有什麼由你決定。這和 [Claude Code Remote Control](https://code.claude.com/docs/en/remote-control) 這類手機「遠端控制」功能方向正好相反：那類功能是**你**用手機去操控某一家廠商的、執行在你電腦上的 AI 代理會話。如果你只需要用手機盯著那個會話，那類功能更簡單：你不必自己執行閘道器。

FinTether 面向的是另一種情況：AI 代理執行在別處（雲端 AI 代理、伺服器、另一臺筆電），需要伸手到**你的**電腦上做幾件特定的事。任何透過 HTTPS 使用 MCP 的 AI 代理都可以接入，不限模型，經過的是你自己架設的閘道器。

## 為什麼不直接用 SSH、VPN 或通道？

它們負責把機器連起來；FinTether 負責在連上之後限制 AI 代理能做什麼。

| | 給 AI 代理一把 SSH 金鑰 | VPN 或通道 + 你自己的 MCP 伺服器 | FinTether |
|---|---|---|---|
| AI 代理能接觸到什麼 | 以該使用者身分拿到完整 shell | 你的伺服器暴露的一切 | 只有你列出的工具，且限於你選定的資料夾 |
| 寫入前是否徵求你同意 | 否 | 除非你自己實作 | 一律需要，在瀏覽器中點選**批准** |
| 按 AI 代理、按裝置授權，可撤銷 | 按金鑰 | 除非你自己實作 | 每個 AI 代理對每臺裝置一個 OAuth 授權；在所有者頁面撤銷 |
| 每次呼叫都有記錄 | shell 歷史（如果有保留） | 除非你自己實作 | 閘道器和裝置上的雜湊鏈稽核日誌 |
| 裝置所在網路是否需要入站連接埠 | 通常需要，或者用 VPN | 取決於工具 | 不需要：裝置主動向外連線 |

## 運作方式

你不在電腦前，但要做的工作還在家裡或辦公室的那臺電腦上：還沒推送的程式碼倉庫、磁碟上的匯出檔案、只能在本地執行的命令列工具。有了 FinTether，你可以讓雲端或另一臺電腦上的 AI 代理連線到那臺電腦，使用上面的檔案和工具繼續完成工作。前提是那臺電腦在線、已與你配對，且該操作獲得授權。

一共三個部分，全部由你自己執行：

| 部分 | 是什麼 | 執行在哪裡 |
|---|---|---|
| **閘道器**（`fintether-gateway`） | 由你自己執行。AI 代理呼叫它，你登入它，裝置主動連到它。 | 裝置能夠存取的任何一臺機器。官方二進位適用於 Linux（x64 或 arm64）；在 Mac 上用 Docker 執行（沒有原生的 macOS 閘道器程式）。閘道器使用自己的 TLS 憑證（私有或自簽 CA 即可）。公開網域名稱是可選的。 |
| **裝置守護程序**（`fintetherd`） | 在存放檔案和工具的電腦上背景執行的程式。它主動**向外**連線你的閘道器，所以這臺電腦的網路上不需要開放任何連接埠。 | 你希望 AI 代理存取的 Mac（Apple 晶片）或 Linux x86_64 電腦。Windows 情況見[平臺支援](#發布狀態與平臺)。 |
| **你的 AI 代理** | 任何透過 HTTPS 使用 [MCP](https://modelcontextprotocol.io/) 的 AI 代理：Cursor、Codex、你自己的執行框架。FinTether 不包含聊天應用，也不包含大模型。 | 任何地方：雲端、你的筆電、另一臺伺服器 |

還有一個人：**你，所有者**。你在閘道器上設定一個密碼，為每臺裝置配對，決定哪個 AI 代理可以使用哪些工具，並且在裝置上寫入任何內容之前點選**批准**。

![FinTether 架構：AI 代理和操作者呼叫閘道器；已註冊的裝置主動外連；策略、審批和允許列表中的工具在裝置上執行；可選的 FinShield 執行防護；稽核日誌分別留在閘道器和裝置本地。](docs/architecture.png)

一次請求的路徑：AI 代理呼叫你閘道器的 MCP 位址 → 閘道器檢查 AI 代理的權限，並透過裝置主動建立的連線轉發請求 → `fintetherd` 檢查你本地的策略，在你選定的資料夾內執行允許的工具（可選在 FinShield 中執行），只把結果傳回。你允許的讀取會立即執行；寫入會等待你在瀏覽器中點選。閘道器和裝置各自在本地磁碟上儲存防篡改的稽核日誌。

## 開始前需要準備

- **一臺能執行閘道器、且裝置能夠存取的機器。**官方二進位適用於 Linux（x64 或 arm64）；在 Mac 上用 Docker 執行閘道器。閘道器使用自己的 TLS 憑證（私有或自簽 CA 即可，見 [standard-quickstart](docs/standard-quickstart.md)）。公開網域名稱是可選的。開源版不提供託管閘道器。
- **裝置：**一臺 Apple 晶片的 Mac 或一臺 Linux x86_64 電腦，AI 代理工作期間必須在線。如果裝置休眠或 `fintetherd connect` 沒在執行，這次工具呼叫會立即失敗，沒有離線佇列。
- **自備 AI 代理和模型。**FinTether 不帶聊天介面，也不帶大模型。
- **規劃好限制。**資料夾、策略、審批和 FinShield 是你收緊 AI 代理能力範圍的手段。把兩臺電腦連起來，本身並不提供任何保護。

## 開始使用

### 五個步驟一覽

1. **閘道器：**在裝置能夠存取的機器上執行 `fintether-gateway`。閘道器使用自己的 TLS 憑證（私有或自簽 CA 即可）。公開網域名稱是可選的。→ [standard-quickstart](docs/standard-quickstart.md)（本地試用）· [部署閘道器](docs/gateway-setup.zh-Hans.md)（公網 Linux 伺服器）
2. **所有者：**開啟閘道器的一次性設定頁面，設定你的所有者密碼。→ [部署閘道器 § 建立所有者帳號](docs/gateway-setup.zh-Hans.md#5-创建所有者账号)
3. **裝置：**在你的 Mac 或 Linux 電腦上執行 `fintetherd pair`，輸入閘道器位址和所有者頁面上產生的配對碼，然後讓 `fintetherd connect` 帶著你想共享的資料夾持續執行。→ [fintetherd](docs/fintetherd.zh-Hans.md)
4. **AI 代理：**在閘道器上為 AI 代理登記一次，然後從 AI 代理發起登入，並選擇它可以使用的工具。→ [接入 AI 代理](docs/connect-an-agent.zh-Hans.md)
5. **開始工作：**AI 代理讀取你允許的檔案，寫入前先徵求你的同意。→ [配對與審批](docs/pairing-and-approvals.zh-Hans.md)

請從發布 tag 安裝，不要用 `main`，並在執行前先讀一遍腳本：

```sh
# 裝置（Apple 晶片的 Mac，或 Linux x86_64）
curl -fsSLO https://raw.githubusercontent.com/finogeeks/fintether/v0.1.2/install.sh
env FINTETHER_VERSION=0.1.2 sh install.sh

# 閘道器（Linux 機器，root 權限）
curl -fsSLO https://raw.githubusercontent.com/finogeeks/fintether/v0.1.2/install-gateway.sh
sudo FINTETHER_VERSION=0.1.2 sh install-gateway.sh
```

- **運維（推薦）：**上面的發行版安裝腳本與[AI 代理安裝概述](docs/agent-setup.md)（英文）。無需 Rust。
- **跟著文件走：**[快速開始](docs/getting-started.zh-Hans.md)。
- **貢獻者 / 嵌入方：**[開發者指南](docs/developer-guide.md) · [從原始碼建置](docs/build-from-source.zh-Hans.md)。

### 安裝

| 我想… | 去這裡 |
|---|---|
| **把安裝交給 AI 代理**（無需 Rust；閘道器與裝置兩臺機器） | [AI 代理安裝概述](docs/agent-setup.md)（英文）· 技能：[閘道器](skills/fintether-gateway-setup/SKILL.md) · [裝置](skills/fintetherd-setup/SKILL.md)（**v0.1.2** tag 已含技能；二進位與安裝腳本固定 `v0.1.2`） |
| 先弄懂這些詞（owner origin、TLS 憑證、配對、PKCE…） | [概念與術語](docs/concepts.zh-Hans.md) |
| 開始前先看完整流程 | [快速開始](docs/getting-started.zh-Hans.md) |
| 在裝置上讀取一個範例檔案 | [第一次成功的任務](docs/first-task.md)（英文） |
| 可選單機試用（僅 Linux x64 二進位） | [快速開始 → 先在一臺電腦上試用](docs/getting-started.zh-Hans.md#先在一台电脑上试用) |
| 在公網 Linux 伺服器上部署閘道器，並設定網域名稱和 TLS 憑證 | [部署閘道器](docs/gateway-setup.zh-Hans.md) |
| 可選：用 Docker 執行標準模式閘道器（從本倉庫建置；不是主要安裝方式） | [packaging/gateway/README.md](packaging/gateway/README.md) |
| 在裝置上安裝並執行 `fintetherd`，弄懂每個參數 | [fintetherd 使用指南](docs/fintetherd.zh-Hans.md) |
| 允許裝置連線我的閘道器，審批 AI 代理的操作 | [配對與審批](docs/pairing-and-approvals.zh-Hans.md) |

### 接入 AI 代理

| 我想… | 去這裡 |
|---|---|
| 讓 Cursor、Codex 或我自己的 AI 代理連線閘道器 | [接入 AI 代理](docs/connect-an-agent.zh-Hans.md) |
| 為 dsh、Codex、Hermes、OpenCode 或 pi 設定 FinTether | [程式設計 AI 代理設定指南](docs/coding-agents.zh-Hans.md)（簡體中文） |

### 加固

| 我想… | 去這裡 |
|---|---|
| 在裝置上加上 FinShield | [與 fintetherd 一起使用 FinShield](docs/finshield.zh-Hans.md) |

### 維護與開發

| 我想… | 去這裡 |
|---|---|
| 更新 fintetherd 或閘道器 | [更新](docs/updating.zh-Hans.md) |
| 從原始碼編譯（**僅供開發者**，非 AI 代理路徑） | [從原始碼建置（進階）](docs/build-from-source.zh-Hans.md) |

## 安全概覽

| 控制 | 效果 |
|---|---|
| 加密 | AI 代理、瀏覽器和裝置都透過 HTTPS/TLS 連線閘道器。裝置在配對時還會記住（「釘選」）你閘道器的身分。 |
| 裝置只能憑你的配對碼加入 | 所有者頁面產生的一次性配對碼，15 分鐘內有效，並需在裝置上確認 |
| AI 代理存取 | OAuth 2.1 + PKCE。每個 AI 代理只獲得你在授權頁面上填寫的那些工具，且只針對一臺裝置。隨時可撤銷。 |
| 寫入 | 一律等待你在瀏覽器中點選**批准** |
| 裝置上 | 你的 `policy.json`、你指定的資料夾、可選的 FinShield |
| 記錄 | 閘道器和裝置上都有雜湊鏈稽核日誌；用 `fintether-cli audit-verify` 校驗 |

詳情：[安全檢查清單](docs/gateway-setup.zh-Hans.md#安全检查清单)、[SECURITY.md](SECURITY.md)。

## 推薦：與 FinShield 一起執行

[FinShield](https://finaios.ai/zh-hant/products/finshield/) 限制 AI 工具在你電腦上能做什麼：可以使用哪些檔案、程式和網路連線。免費下載，可選，但強烈建議使用。

FinTether 讓 AI 代理使用你電腦上的工具和命令；FinShield 用作業系統級的隔離約束這些工具*如何*執行。開啟 FinShield 後端後，如果 FinShield 缺失或損壞，`fintetherd` 會拒絕執行工具，而不是在沒有防護的情況下執行。

| | 內建後端（預設） | 使用 FinShield |
|---|---|---|
| 工具如何執行 | 只能在你選定的資料夾內；寫入需要你批准。不是加固的沙箱。 | 每次工具執行都包在 FinShield 的系統級隔離裡 |
| 防護缺失時 | 不適用 | 失敗即關閉：工具不會執行 |
| 安裝 | 無需額外安裝 | 安裝 FinShield，然後在 `fintetherd connect` 加上 `--execution-backend finsafe` |

分步說明：[docs/finshield.zh-Hans.md](docs/finshield.zh-Hans.md)。

## 發布狀態與平臺

FinTether 尚處於 1.0 之前。最新發布是 **v0.1.2**，在 [Releases 頁面](https://github.com/finogeeks/fintether/releases)，附 `SHA256SUMS`。下載的程式**未簽名**，macOS 第一次執行時會出現 Gatekeeper 警告（[fintetherd 指南](docs/fintetherd.zh-Hans.md#macos允许运行未签名的程序)說明了如何放行）。首次安裝請使用上面帶 tag 的安裝腳本與 AI 代理技能，不要從原始碼建置。

### v0.1.2 一覽

| | 目前支援 | 尚未支援 / 已知限制 |
|---|---|---|
| **裝置** | macOS（Apple 晶片）、Linux x86_64 | Windows x64：`fintetherd` 二進位以發行 zip 提供，但尚不支援引導式 `pair` / `connect`，首次安裝請使用 Mac 或 Linux 裝置。不支援 Linux arm64 裝置和 Intel Mac。 |
| **閘道器** | Linux x64 / arm64 發行包 | 無 macOS 閘道器二進位 |
| **連線** | `fintetherd connect` 執行時的即時會話 | 裝置休眠時無離線工具呼叫佇列 |
| **信任** | [Releases](https://github.com/finogeeks/fintether/releases) 提供 `SHA256SUMS` | 二進位未簽名（macOS 首次需處理 Gatekeeper） |

## 面向運維和開發者

### 哪些是開源的？

| 層級 | 說明 |
|---|---|
| **本倉庫（Apache-2.0）** | `fintether-gateway`、`fintetherd`、MCP/OAuth 操作介面、內建執行後端、雜湊鏈稽核 |
| **可選元件（[FinShield](docs/finshield.zh-Hans.md)）** | 工具執行的作業系統級隔離；獨立產品與授權 |
| **參考 / 生態** | [FinClaw 參考 harness](docs/agent-harnesses.md) — 自架不必安裝 |
| **商業版** | [FinTether Enterprise](docs/editions.md) |

### 你要執行什麼 vs 倉庫裡有什麼

自架只需要**本倉庫的兩個程式**（發行版二進位或安裝腳本）。其他頂層的 `fintether-*` crate 是函式庫與開發工具。

| 安裝 / 執行 | 建置自 | 首次安裝可忽略 |
|---|---|---|
| **`fintether-gateway`** | `fintether-server` crate（`src/bin/fintether-gateway.rs`） | 協定、稽核、測試 crate（見[開發者指南](docs/developer-guide.md)） |
| **`fintetherd`** | `fintetherd` crate（依賴 `fintether-agent`、`fintether-runtime` 等） | `fintether-cli`（稽核校驗與開發運維）、`fintether-testkit` / `fintether-integration`（測試） |
| **你的 MCP AI 代理** | 不在本倉庫 | `fintether-agent` 供嵌入方使用，不是你日常用的聊天 AI 代理 |

### 信任與會話流程

裝置**配對**與持續的**出站 WebSocket** 獨立於 AI 代理的 **OAuth 2.1 + PKCE**。參見[概念文件中的時序圖](docs/concepts.md#two-trust-paths)。

## 參考文件

| 文件 | 內容 |
|---|---|
| [http-api.md](docs/http-api.md) | 所有 HTTP 和 MCP 路由及其鑑權方式（英文） |
| [developer-guide.md](docs/developer-guide.md) | crate、協定、`tools.toml`、嵌入、測試環境（英文） |
| [coding-agents.zh-Hans.md](docs/coding-agents.zh-Hans.md) | dsh、Codex、Hermes、OpenCode、pi 的已測試 MCP 設定（簡體中文） |
| [agent-harnesses.md](docs/agent-harnesses.md) | FinClaw 參考實作與舊版令牌模式（英文） |
| [workspace-execution.md](docs/workspace-execution.md) · [environment-preparation.md](docs/environment-preparation.md) | 透過 MCP 管理工作區與執行環境（英文） |
| [production-deployment.md](docs/production-deployment.md) | 稽核檔案、策略重載、發布產物（英文） |
| [產品與需求調研](docs/research/README.md) | 帶日期的使用者調研、證據與建議優先級（英文） |

## 版本

本倉庫是 **FinTether**，以 Apache-2.0 開源。**FinTether Enterprise** 是商業版本。詳見 [editions.md](docs/editions.md) 與 [finaios.ai](https://finaios.ai/zh-hant/products/fintether/enterprise/)。

## 授權

FinTether 採用 [Apache License, Version 2.0](LICENSE)。第三方元件列在 [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md)，專案歸屬見 [NOTICE](NOTICE)。

**FinShield** 和 **FinClaw** 是獨立產品，各有自己的條款；安裝腳本只會取得你選擇安裝的、已釘選版本的二進位。

---

FinTether 是 Finogeeks 的 [FinAI OS](https://finaios.ai/zh-hant/) 的一部分。
