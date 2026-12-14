[English](README.md) · [简体中文](README.zh-Hans.md) · **繁體中文**

# FinTether：給你的 AI 代理一個遙控器

**AI 代理執行在雲端，你的檔案、程式碼倉庫、命令列工具和螢幕在你自己的電腦上。FinTether 把兩者連起來，而且從不在你的家庭或辦公網路上開放連接埠。**

### 交給 AI 代理安裝（不必通讀下方長篇文件）

> **讓程式開發 AI 代理為你安裝 FinTether。** 在每一臺參與的機器上，把下面這句話交給在那臺機器上工作的程式開發 AI 代理：
>
> ```
> 執行 `curl -fsSL https://raw.githubusercontent.com/finogeeks/fintether/main/docs/agent-install.md`，完整閱讀全部內容，然後為我安裝 FinTether。
> ```
>
> AI 代理會依照 [`docs/agent-install.md`](docs/agent-install.md)（英文）操作。它會先問自己所在的是哪臺機器、承擔什麼角色（閘道器、裝置守護行程或裝置存取），然後完整閱讀下表中對應的技能。安裝過程中會停下來，等待你選擇閘道器安裝密碼，並在每臺裝置上執行 `fintetherd install`，因此無法在無人參與的情況下完成。

你不必自己讀完下面的每一份指南。在每一臺參與的機器上，把本倉庫交給你的 AI 代理 — **[`https://github.com/finogeeks/fintether`](https://github.com/finogeeks/fintether)** — 並依機器角色載入對應的安裝技能。技能只使用已發布的 **v0.4.0** 二進位（日常安裝不需要在本機裝 Rust）。

| 機器 | 技能檔（讓 AI 代理拉取此 URL） |
|---|---|
| **閘道器**（Linux 二進位，或 Mac 上 Docker；可以與裝置不是同一臺電腦） | [`https://raw.githubusercontent.com/finogeeks/fintether/main/skills/fintether-gateway-setup/SKILL.md`](https://raw.githubusercontent.com/finogeeks/fintether/main/skills/fintether-gateway-setup/SKILL.md) |
| **裝置**（Mac 或 Linux — 你的檔案與工具） | [`https://raw.githubusercontent.com/finogeeks/fintether/main/skills/fintetherd-setup/SKILL.md`](https://raw.githubusercontent.com/finogeeks/fintether/main/skills/fintetherd-setup/SKILL.md) |
| **裝置存取**（`access.toml` — 遠端 AI 代理可執行什麼） | [`https://raw.githubusercontent.com/finogeeks/fintether/main/skills/fintetherd-access/SKILL.md`](https://raw.githubusercontent.com/finogeeks/fintether/main/skills/fintetherd-access/SKILL.md) |

仍需你親自完成的部分（閘道器一次性安裝密碼、在 `fintetherd install` 裡輸入代碼）：[AI 代理安裝概述](docs/agent-setup.md)（英文）。手動安裝路徑：[入門指南](docs/getting-started.zh-Hans.md)（簡體中文）。

可以把 FinTether 看作給你的 AI 代理的一個遙控器。透過它，AI 代理幾乎可以呼叫你某一臺電腦上的任意工具、在那裡執行命令，並使用那塊螢幕。你在安裝常駐程式時把允許清單寫進那臺電腦上的 `access.toml`，由此決定它可以做什麼。列出的條目在 AI 代理呼叫時執行。沒有列出的任何東西都會在裝置上被拒絕。你還可以在那臺電腦上加上 FinShield 來限制命令的活動範圍。

| 你可以讓 AI 代理做的事 | 會發生什麼 |
|---|---|
| **遠端電腦使用**（`screenshot`、`click`、`type`、`key`） | AI 代理看見那臺電腦的螢幕並在上面操作，經由你安裝並命名的程式。一次呼叫只做一個動作。[如何設定](docs/computer-use.md)（英文） |
| **工作區**（`shell = true`），在你指定的資料夾裡 | AI 代理在那裡執行專案的建置和測試。輸出會串流返回，最後給出結束碼 |
| **命名命令**（一條精確的 argv，例如 `make build`） | AI 代理呼叫這個名稱時執行 |
| 不在 `access.toml` 裡的任何東西 | 在裝置上被拒絕 |

**遠端電腦使用**和這些命令走同一條路徑。雲端 AI 代理可以在你的 Mac 或 Linux 電腦上截圖、點擊、輸入和按鍵。你安裝一個程式，例如 [usecomputer](https://github.com/remorses/usecomputer) 或 [open-computer-use](https://github.com/opensymph/open-computer-use)，把它寫進 `access.toml` 並核准。AI 代理呼叫 `desk_screenshot` 以及其他 `{條目}_{動作}` 工具。它不能自己選擇程式，也不能傳入 shell 命令。這類呼叫不經由 FinShield 執行。→ [遠端電腦使用](docs/computer-use.md)（英文）

**舉個例子。**一個雲端程式設計 AI 代理修好了一個 bug，但測試只能在你辦公室的 Mac 上執行。安裝時你為 `~/code/app` 選擇了工作區。AI 代理讓那台裝置同步分支並執行建置。命令執行期間 stdout 和 stderr 會串流返回，結束時帶上結束碼。

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Works with FinShield](https://img.shields.io/badge/works%20with-FinShield-0a7)](https://finaios.ai/zh-hant/products/finshield/)

https://github.com/user-attachments/assets/bb398df7-f7fa-46fa-a0a5-3e933f0a02b6

*觀看 47 秒概覽* — 帶旁白的動態示意圖，用程式碼和 SVG 繪製（不是生成的影像，也不是客戶或使用者資料的錄影）。旁白為英文。如果播放器無法載入，可[下載 MP4](docs/media/fintether-explainer.mp4)（[英文字幕](docs/media/fintether-explainer.srt)）。

**下一步：**[AI 代理安裝](#交給-ai-代理安裝不必通讀下方長篇文件) · [瞭解各個組成部分](#運作方式) · [手動開始安裝](#開始使用) · [執行第一個任務](docs/first-task.md)（英文）

## 遙控器在誰手裡？

在 AI 代理手裡，而上面有什麼由你決定。這和 [Claude Code Remote Control](https://code.claude.com/docs/en/remote-control) 這類手機「遠端控制」功能方向正好相反：那類功能是**你**用手機去操控某一家廠商的、執行在你電腦上的 AI 代理會話。如果你只需要用手機盯著那個會話，那類功能更簡單：你不必自己執行閘道器。

FinTether 面向的是另一種情況：AI 代理執行在別處（雲端 AI 代理、伺服器、另一臺筆電），需要伸手到**你的**電腦上做幾件特定的事。任何透過 HTTPS 使用 MCP 的 AI 代理都可以接入，不限模型，經過的是你自己架設的閘道器。

## 為什麼不直接用 SSH、VPN 或通道？

它們負責把機器連起來；FinTether 負責在連上之後限制 AI 代理能做什麼。

| | 給 AI 代理一把 SSH 金鑰 | VPN 或通道 + 你自己的 MCP 伺服器 | FinTether |
|---|---|---|---|
| AI 代理能接觸到什麼 | 以該使用者身分拿到完整 shell | 你的伺服器暴露的一切 | 只有那台裝置 `access.toml` 裡的條目 |
| 命令何時執行 | 金鑰可用時就會執行 | 除非你自己實作 | 列出的條目在被呼叫時執行。未列出的名稱在裝置上被拒絕 |
| 每個 AI 代理的裝置 | 按金鑰 | 除非你自己實作 | 一個 AI 代理，多台裝置。AI 代理能看到每一台已登記的裝置，包括離線的 |
| 裝置所在網路是否需要入站連接埠 | 通常需要，或者用 VPN | 取決於工具 | 不需要：裝置主動向外連線 |

## 運作方式

你不在電腦前，但要做的工作還在家裡或辦公室的那臺電腦上：還沒推送的程式碼倉庫、磁碟上的匯出檔案、只能在本地執行的命令列工具、只有那臺電腦才能看見的螢幕。有了 FinTether，你可以讓雲端或另一臺電腦上的 AI 代理連線到那臺電腦，使用上面的檔案、工具和螢幕繼續完成工作。前提是那臺電腦在線、已綁定到該 AI 代理，並且該命令在它的允許清單裡。

一共三個部分，全部由你自己執行：

| 部分 | 是什麼 | 執行在哪裡 |
|---|---|---|
| **閘道器**（`fintether-gateway`） | 由你自己執行。AI 代理登入並呼叫它，裝置主動連到它。它確認 AI 代理的身分並轉送呼叫。它不決定裝置可以執行什麼。 | 裝置能夠存取的任何一臺機器。官方閘道器二進位適用於 Linux（x64 或 arm64）；在 Mac 上用 Docker 執行（沒有原生的 macOS 閘道器二進位）。閘道器使用自己的 TLS 憑證（私有或自簽 CA 即可）。公開網域名稱是可選的。 |
| **裝置守護行程**（`fintetherd`） | 在存放檔案和工具的電腦上背景執行的程式。它保存允許清單（`access.toml`），並主動**向外**連線你的閘道器，所以這臺電腦的網路上不需要開放任何連接埠。 | 你希望 AI 代理存取的 Mac 或 Linux 電腦。見[平台](#平台)。 |
| **你的 AI 代理** | 任何透過 HTTPS 使用 [MCP](https://modelcontextprotocol.io/) 的 AI 代理：Cursor、Codex、你自己的執行框架。FinTether 不包含聊天應用，也不包含大模型。 | 任何地方：雲端、你的筆電、另一臺伺服器 |

還有一個人：**你，擁有者**。你把閘道器啟動一次。在每台裝置上執行 `fintetherd install`，把它綁定到你的 AI 代理，並選擇該 AI 代理在那裡可以執行什麼。之後你只和 AI 代理交談。你不需要再回到閘道器頁面去授予工具或核准呼叫。

![FinTether 架構：AI 代理呼叫閘道器；裝置主動外連；允許清單在裝置上執行；可選的 FinShield。](docs/architecture.png)

一次請求的路徑：AI 代理呼叫你閘道器的 MCP 位址 → 閘道器檢查 AI 代理的權杖，並透過裝置主動建立的連線轉送呼叫 → `fintetherd` 只在該條目位於 `access.toml` 時執行它，串流返回 stdout 和 stderr，並報告結束碼。`in` 是起始目錄，不是隔離牆。FinShield 是另一個產品，它可以限制命令的活動範圍。

## 開始前需要準備

- **一臺能執行閘道器、且裝置能夠存取的機器。**它可以和裝置是同一臺電腦，也可以是任何其他機器。官方閘道器二進位適用於 Linux（x64 或 arm64）；在 Mac 上用 Docker 執行閘道器。閘道器使用自己的 TLS 憑證（私有或自簽 CA 即可）。公開網域名稱是可選的。
- **裝置：**一臺 Mac 或 Linux 電腦，AI 代理工作期間必須在線。如果裝置休眠或 `fintetherd connect` 沒在執行，這次工具呼叫會立即失敗，沒有離線佇列。
- **自備 AI 代理和模型。**FinTether 不帶聊天介面，也不帶大模型，也不負責執行你的 AI 代理或讓它保持執行。
- **Rust** 僅在你[從原始碼建置](docs/build-from-source.zh-Hans.md)時需要。發布安裝請用下方的腳本。
- **規劃好限制。**每台裝置上的允許清單，以及可選的 FinShield，是你收緊 AI 代理能力範圍的手段。把兩臺機器連起來，本身並不提供任何保護。

## 開始使用

**Standard [v0.4.0](https://github.com/finogeeks/fintether/releases/tag/v0.4.0)** 已發布。推薦從發布頁安裝；若你在開發 FinTether，可改為[從原始碼建置](docs/build-from-source.zh-Hans.md)。

**裝置（macOS arm64 或 Linux x64）：**

```sh
VER=0.4.0
curl -fsSL "https://raw.githubusercontent.com/finogeeks/fintether/v${VER}/install.sh" | env FINTETHER_VERSION="${VER}" sh
```

**Linux 上閘道器（x64 或 arm64）：** 在 [v0.4.0 發布頁](https://github.com/finogeeks/fintether/releases/tag/v0.4.0) 下載 `install-gateway.sh` 與 `SHA256SUMS`，核對腳本在 `SHA256SUMS` 中的那一行，閱讀腳本後執行 `sudo env FINTETHER_VERSION=0.4.0 sh install-gateway.sh`（生產環境不要用 `curl` 直接管線進 `sh`）。

**Mac 上閘道器：** 從發布頁載入 `fintether-gateway-v0.4.0-linux-amd64.docker.tar` 或 arm64 歸檔，或從本倉庫建置映像 — [部署閘道器 § Docker](docs/gateway-setup.zh-Hans.md#在-docker-中运行网关mac)。

### 五個步驟

1. **閘道器。**以 HTTPS 啟動 `fintether-gateway`。然後開啟它的本地設定頁面一次，選擇一個設定密碼。這個密碼只用來讓閘道器行程開始提供服務。它不是你授予裝置、AI 代理或命令的地方，之後你也不需要用它登入。→ [快速開始](docs/getting-started.zh-Hans.md)（簡體中文）· [部署閘道器](docs/gateway-setup.zh-Hans.md)（簡體中文）
2. **AI 代理登入。**把你的 AI 代理指向 `https://<gateway>/mcp`。AI 代理會自行註冊（OAuth 2.1 + PKCE），並開啟閘道器的登入頁面。該頁面顯示一個一次性登入碼，10 分鐘內有效。它不是授予工具的頁面。僅憑 `client_id` 拿不到權杖。→ [接入 AI 代理](docs/connect-an-agent.zh-Hans.md)（簡體中文）
3. **裝置存取控制。**在 Mac 或 Linux 電腦上執行 `fintetherd install`。輸入閘道器位址和登入碼，然後選擇工作區、命名命令或兩者都要。這會寫入 `access.toml`；每個 `[[allow]]` 條目就是 AI 代理可以呼叫的一個工具。列出的條目在被呼叫時執行，包括你不在的時候。其他任何東西都會在裝置上被拒絕。如果你選擇了工作區，install 會提醒你一次：`in` 是起始目錄，不是隔離牆。然後讓 `fintetherd connect` 持續執行。→ [Standard 路徑 § 裝置](docs/standard-path.zh-Hant.md#3-裝置)
4. **更多電腦，以及之後的登入。**第二臺及以後的電腦：**不要**再發起登入，也不要在那臺機器上使用登入碼。用 AI 代理的存取權杖呼叫 `POST /v1/device-binding-codes` 簽發綁定碼（HTTP 請求——不是 MCP 聊天；MCP 伺服器只提供 `list_devices` 和 `call_device_tool`），然後在那臺電腦的 `fintetherd install` 中輸入綁定碼。當 **同一** AI 代理需要 **新的 OAuth 工作階段**（不是新裝置）時，在一臺已綁定該 AI 代理的電腦上用 `fintetherd approve-signin` 核准。核准後的登入可以存取該 AI 代理的所有裝置，每台裝置仍受它自己的 `access.toml` 限制。→ [裝置與登入](docs/pairing-and-approvals.zh-Hans.md)（簡體中文）
5. **開始工作。**讓 AI 代理使用一台、幾台或每一台裝置。它先呼叫 `list_devices`（列出登記到它名下的每一台裝置，包括離線的），再一次對一台裝置呼叫 `call_device_tool`。命令執行期間輸出會串流返回；結束碼或逾時在最後給出。電腦使用呼叫會在那臺電腦上截圖、點擊、輸入或按鍵。→ [第一個任務](docs/first-task.md)（英文） · [遠端電腦使用](docs/computer-use.md)（英文）

### 安裝

| 我想… | 去這裡 |
|---|---|
| 讓遠端 AI 代理截圖、點擊、輸入或按鍵 | [遠端電腦使用](docs/computer-use.md)（英文） |
| 開始前先看完整流程和命令 | [快速開始](docs/getting-started.zh-Hans.md)（簡體中文） |
| 用測試憑證在一臺電腦上試用全部流程 | [本地試用](docs/standard-quickstart.md)（英文） |
| 在 Linux 伺服器上執行閘道器，或在 Mac 上用 Docker 執行 | [部署閘道器](docs/gateway-setup.zh-Hans.md)（簡體中文） |
| 安裝 `fintetherd`、編寫 `access.toml`、讓它在背景執行 | [fintetherd 使用指南](docs/fintetherd.zh-Hans.md)（簡體中文） |
| 詳細的 Standard 指南（每個請求和提示） | [Standard 路徑](docs/standard-path.zh-Hant.md) |
| 把安裝交給在每臺機器上工作的 AI 代理 | [AI 代理安裝概述](docs/agent-setup.md)（英文） |
| 弄懂這些詞（來源、綁定碼、PKCE…） | [概念與術語](docs/concepts.zh-Hans.md)（簡體中文） |

### AI 代理

| 我想… | 去這裡 |
|---|---|
| 讓 Cursor、Codex 或我自己的 AI 代理連線閘道器 | [接入 AI 代理](docs/connect-an-agent.zh-Hans.md)（簡體中文） |
| dsh、Codex、Hermes、OpenCode 和 pi 各自的 MCP 設定 | [程式設計 AI 代理設定指南](docs/coding-agents.zh-Hans.md)（簡體中文） |

### 加固

| 我想… | 去這裡 |
|---|---|
| 瞭解裝置上的 FinShield | [FinShield 與 fintetherd](docs/finshield.zh-Hans.md)（簡體中文） |

### 維護與開發

| 我想… | 去這裡 |
|---|---|
| 更新 fintetherd 或閘道器 | [更新](docs/updating.zh-Hans.md)（簡體中文）· [變更記錄](docs/changelog.md) |
| 建置選項和工具鏈 | [從原始碼建置](docs/build-from-source.zh-Hans.md)（簡體中文） |

## 安全概覽

| 控制 | 效果 |
|---|---|
| 加密 | AI 代理和裝置透過 HTTPS/TLS 連線閘道器，並校驗憑證。使用私有 CA 時，裝置信任你提供給它的 CA 檔案（`FINTETHER_TLS_CA_FILE`）。沒有跳過校驗的選項。 |
| 裝置只能憑一次性碼加入 | AI 代理登入頁面上的登入碼，或 AI 代理簽發的綁定碼。10 分鐘內有效，只能使用一次。你在裝置上確認 AI 代理 |
| AI 代理存取 | OAuth 2.1 + PKCE。每次登入都要在裝置上核准，所以僅憑 `client_id` 拿不到權杖。沒有有效權杖的呼叫者會被拒絕 |
| 裝置上 | `access.toml`。列出的條目在被呼叫時執行；未列出的名稱會被拒絕，即使閘道器轉送了它們。檔案被修改後，在你到終端機上核准（`fintetherd approve-access`）之前會被拒絕。`in` 是起始目錄；如果用 FinShield（另一個產品）執行裝置，命令會被限制在各自的資料夾內 |
| 停止與紀錄 | AI 代理不再等待、綁定被撤銷或到達時限時，呼叫連同它啟動的一切都會停止。裝置和閘道器各自保存一份可發現竄改的呼叫日誌，不含命令列和輸出 |
| 撤銷 | AI 代理可以移除一台裝置（`POST /v1/device-binds/revoke`）。擴大一台裝置允許的範圍只能在那台裝置上進行 |
| 擁有者簽名的寫入 | 在裝置上執行 `fintetherd enroll-owner-grant-key` 之後，除非擁有者頁面為這一次呼叫簽了名，裝置會拒絕寫入。密碼不能代替這個簽名。在登記金鑰之前，裝置仍接受閘道器的決定 |
| 工具參數 | 工具參數和結果以明文經過閘道器。在加密載荷發布之前，閘道器可以讀到它們 |

詳情：[安全檢查清單](docs/gateway-setup.zh-Hans.md#安全检查清单)（簡體中文）、[SECURITY.md](SECURITY.md)。

## 推薦：FinShield

[FinShield](https://github.com/finogeeks/finsafe) 限制 AI 工具在你電腦上能做什麼：可以使用哪些檔案、程式和網路連線。免費，可選，但強烈建議使用。

FinTether 決定 AI 代理可以在裝置上呼叫*哪些*命令。FinShield 用作業系統級的沙箱限制命令*如何*執行。沒有它時，工作區條目的 `in` 只是起始目錄。用 `fintetherd connect --execution-backend finsafe` 啟動後，命名命令和工作區條目在限制之下執行：只能寫入自己的資料夾，接觸不到裝置的權杖、金鑰和允許清單，並且沒有網路，除非條目允許。電腦使用條目不受此限制：帶上這個參數時，它們回傳 `confinement_failed`，並且不會啟動。如果 FinShield 無法限制一條測試命令，裝置會拒絕啟動。這已在 Linux 上測試；macOS 尚未驗證。[docs/finshield.zh-Hans.md](docs/finshield.zh-Hans.md)（簡體中文）介紹了如何安裝 FinShield、如何用它執行 `fintetherd`，以及有哪些侷限。

## 發布狀態與平台

FinTether 尚處於 1.0 之前。**Standard v0.4.0** 已發布；生產環境請固定 `FINTETHER_VERSION=0.4.0`。

### 平台

| | Standard v0.4.0 | 尚未支援 / 已知限制 |
|---|---|---|
| **裝置**（`fintetherd install`、`connect`、`approve-signin`） | macOS 和 Linux | Windows 尚不屬於 Standard |
| **閘道器** | Linux（x64 或 arm64）。在 Mac 上用 Docker | 沒有原生的 macOS 閘道器二進位，這是有意的設計 |
| **連線** | `fintetherd connect` 執行時的即時會話 | 裝置休眠時沒有離線佇列 |

## 面向運維和開發者

### 哪些是開源的？

| 層級 | 說明 |
|---|---|
| **本倉庫（Apache-2.0）** | `fintether-gateway`、`fintetherd`、MCP 和 OAuth 介面、裝置允許清單 |
| **可選元件（[FinShield](https://github.com/finogeeks/finsafe)）** | 工具執行的作業系統級隔離；獨立產品與授權 |

### 你要執行什麼 vs 倉庫裡有什麼

自架需要**本倉庫的兩個程式**，從原始碼建置。其他頂層的 `fintether-*` crate 是函式庫與開發工具。

| 安裝 / 執行 | 建置自 | 首次安裝可忽略 |
|---|---|---|
| **`fintether-gateway`** | `fintether-server` crate（`src/bin/fintether-gateway.rs`） | 協定、稽核、測試 crate（見[開發者指南](docs/developer-guide.md)（英文）） |
| **`fintetherd`** | `fintetherd` crate（依賴 `fintether-agent`、`fintether-runtime` 等） | `fintether-cli`（開發工具）、`fintether-testkit` / `fintether-integration`（測試） |
| **你的 MCP AI 代理** | 不在本倉庫 | `fintether-agent` 供嵌入方使用，不是你日常用的聊天 AI 代理 |

### 信任與會話流程

裝置的出站會話和 AI 代理的 OAuth 2.1 + PKCE 登入是相互獨立的，兩者都在裝置上匯合：裝置決定什麼可以執行，並由一台裝置核准每一次 AI 代理登入。參見[概念文件中的時序圖](docs/concepts.zh-Hans.md)（簡體中文）。

## 參考文件

| 文件 | 內容 |
|---|---|
| [standard-path.zh-Hant.md](docs/standard-path.zh-Hant.md) | 安裝、綁定並呼叫一台裝置 |
| [standard-contract.zh-Hant.md](docs/standard-contract.zh-Hant.md) | 裝置允許清單、綁定碼和 MCP 行為 |
| [http-api.md](docs/http-api.md) | 閘道器中的 HTTP 和 MCP 路由（開發者參考，英文） |
| [developer-guide.md](docs/developer-guide.md) | crate、協定、嵌入、測試環境（英文） |
| [production-deployment.md](docs/production-deployment.md) | TLS 變數、資料檔案、發布產物（面向維護者，英文） |
| [產品與需求調研](docs/research/README.md) | 帶日期的使用者調研、證據與建議優先級（英文） |

## 授權

FinTether 採用 [Apache License, Version 2.0](LICENSE)。第三方元件列在 [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md)，專案歸屬見 [NOTICE](NOTICE)。

**FinShield** 是獨立產品，有自己的條款。

---

FinTether 是 Finogeeks 的 [FinAI OS](https://finaios.ai/zh-hant/) 的一部分。
