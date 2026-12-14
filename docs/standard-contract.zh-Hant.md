# FinTether Standard 契約

這是 FinTether Standard 裡裝置存取的契約。涵蓋 Mac、Linux 和 Windows。在 Windows 上，工作區 shell 條目以及 `.bat` 或 `.cmd` 程式會以 `shell_unsupported` 拒絕，FinShield 受保護執行會以 `guarded_platform_unsupported` 拒絕。簽名的擁有者配對、引導、擁有者檔案系統存取和 `fintetherd rename` 不屬於 Windows 裝置。

允許清單在裝置上。閘道器負責確認 AI 代理身份並轉送呼叫。它不決定這台裝置上有哪些命令，也不能自行增加命令。

## AI 代理身份

- AI 代理是閘道器的 OAuth 2.1 公開客戶端（依 MCP 授權），使用 PKCE `S256`。資源是 `{閘道器來源}/mcp`。範圍是 `fintether.device`。
- **首選：客戶端 ID 中繼資料文件（CIMD）。** 若 AI 代理可提供穩定的公網 HTTPS 中繼資料文件，則以該文件 URL 作為 `client_id`。閘道器在授權時擷取文件（或短期 HTTP 快取），要求 `client_id` 與 URL 完全一致，且 `redirect_uri` 須列於文件中。CIMD 僅證明有人能在該 URL 提供 JSON。登入頁與裝置提示須顯示 URL（及其主機），並標示**未驗證、自述中繼資料、非第一方**。文件中的 `client_name` 不得看起來已驗證；自述的 `first_party` / `verified` 欄位忽略。擷取不得核發權杖。
- **後備：動態客戶端登記（DCR）。** 若 AI 代理無法提供閘道器可擷取的公網 HTTPS URL（無公網文件或私網／回環／同機位址），則以 `POST /oauth/register` 登記。閘道器回傳以 `agent_` 開頭的穩定 `client_id`。登記不核發權杖。登入與裝置提示須標示**自行登記**，並顯示 `agent_*` id 與登記的 `redirect_uri`；不得看起來已驗證。自行登記的 `client_name` 不是信任信號。
- 同時支援兩者的客戶端應優先使用 CIMD。閘道器同時公布 `client_id_metadata_document_supported: true` 與 `registration_endpoint`。
- 只知道 `client_id` 拿不到權杖。每次登入都由裝置主人在裝置上核准（見[登入核准](#登入核准)）。
- 沒有有效存取權杖的呼叫者會被拒絕（`401`，以及指向受保護資源元資料的 `WWW-Authenticate`）。
- 存取權杖有效期 **1 小時**。重新整理權杖會輪換。重複使用已用過的重新整理權杖會丟掉該客戶端的權杖。

## 登入核准

- Standard 的 `GET /oauth/authorize`（`resource` = `{閘道器來源}/mcp`）不要求閘道器上擁有者登入，亦不得重新導向至 `/owner`。不會立刻重新導向至 AI 代理。頁面顯示 AI 代理名稱、`client_id`、上述登記標籤與一次性的**登入碼**（格式與綁定碼相同）。頁面每隔幾秒自動重新整理，同一請求始終顯示同一登入碼。
- 若 `client_id` 為 CIMD URL，閘道器須先驗證文件再顯示頁面。無效或不匹配中繼資料在本地拒絕（HTTP 400）。暫時擷取失敗為 HTTP 503。不得重新導向至聲稱的 `redirect_uri`。私網、回環與鏈路本地位址的元資料 URL 拒絕（應改用 DCR）。
- 若 `client_id` 未知且不是有效 CIMD URL，在本地拒絕（HTTP 400）；不得要求擁有者登入 `/owner` 完成 Standard 授權。
- 登入碼只能使用一次，**10 分鐘**內有效。每個 AI 代理同時最多開啟 32 個登入頁面，超出回傳 `429`。
- **還沒有裝置的 AI 代理：**主人把登入碼輸入 `fintetherd install`。裝置會提示該 AI 代理正在登入，並要求確認。確認後，這台裝置完成綁定，登入也隨之獲准。
- **已經有裝置的 AI 代理：**在新電腦上，`fintetherd install` 會拒絕這個登入碼（`409`，`agent_has_devices`）。主人在已經綁定該 AI 代理的電腦上執行 `fintetherd approve-signin` 並輸入登入碼。裝置會顯示該 AI 代理能存取多少台裝置，並要求確認：獲准的登入可以存取其中每一台。
- 確認後，頁面帶著 `code` 和 `state` 重新導向到 AI 代理的 `redirect_uri`。AI 代理用 PKCE verifier 在 `POST /oauth/token` 兌換授權碼。拒絕，或登入碼過期時，重新導向帶上 `error=access_denied`。
- 綁定到其他 AI 代理的裝置不能核准這次登入。

`approve-signin` 使用的裝置端點（JSON，不帶 bearer 權杖；裝置用自己的裝置權杖證明身分）：

| 端點 | 請求本文 | 回傳 |
|---|---|---|
| `POST /v1/agent-signins` | `device_token`、`code` | `claim_id`、`agent`（`client_id`、`client_name`）、`devices` |
| `POST /v1/agent-signins/confirm` | `device_token`、`claim_id` | `approved: true` |
| `POST /v1/agent-signins/cancel` | `device_token`、`claim_id` | `approved: false` |

## 裝置綁定碼

- 已認證的 AI 代理用 `POST /v1/device-binding-codes` 簽發綁定碼。
- 綁定碼是 Crockford 字母表中的 16 個字元，顯示為 `XXXX-XXXX-XXXX-XXXX`。
- 它 **只能使用一次**，從簽發起 **10 分鐘**（`600` 秒）內有效。
- 裝置主人在那台電腦上把它輸入 `fintetherd install`（並設定**顯示名稱**，透過安裝提示或 `--name`）。裝置會顯示 AI 代理的名稱和 `client_id`，並在儲存綁定之前要求確認。
- 閘道器記下 `client_id` ↔ `device_id`，以便轉送。這份目錄不是允許清單。
- 第二台裝置使用同一 AI 代理簽發的新綁定碼。擴大 AI 代理可以執行的內容，或改綁另一個 AI 代理，都要再次在這台裝置上操作。
- AI 代理可以刪除自己的目錄紀錄（`POST /v1/device-binds/revoke`）。這會停止呼叫，包括正在執行的呼叫：裝置停止該命令，等待中的呼叫得到 `revoked`，裝置工作階段被關閉。它不會增加命令。

## 允許清單檔案

路徑：`<資料目錄>/access.toml`，權限 `0600`，擁有者是執行 `fintetherd` 的使用者。裝置在每次呼叫時重新讀取它，並且只在它與主人核准過的內容一致時才使用它（見[主人對檔案的核准](#主人對檔案的核准)）。

### 裝置顯示名稱

- 安裝時，主人設定**顯示名稱**（`fintetherd install --name …` 或 `Name this device` 提示）。保存在本機的 `device_profile.json` 中，並在註冊與每次 `connect` 時傳給閘道器。
- `list_devices` 以 `display_name` 回傳。AI 代理可以把它展示給主人；**`call_device_tool` 仍只使用 `device_id`**。
- 名稱在去掉首尾空白後為 1–64 個 Unicode 字元；控制字元會被拒絕。同一 AI 代理下允許重複顯示名稱；用 `device_id` 區分裝置。
- 只能在裝置上改名：`fintetherd rename --name …`，`--data-dir` 須與 install 時相同。請重新啟動 `fintetherd connect`，讓下一次 hello 發布新名稱（Standard 工作階段沒有執行中改名）。閘道器或 `/owner` 不能改名。

`fintetherd install` 提供三種選擇：工作區、命名命令，或兩者都要。在 Windows 上只提供命名命令。檔案至少有一條、至多 32 條。

命名命令或工作區條目是這台裝置上的一個工具。電腦使用條目按每個允許的動作各成為一個工具。沒有內建工具目錄。不在檔案裡的名稱會在裝置上被拒絕，即使閘道器把呼叫轉了過來。

### 欄位

| 欄位 | 是否必要 | 意義 |
|---|---|---|
| `name` | 是 | 工具名稱。`[A-Za-z0-9_-]`，1–64 個字元，在檔案內唯一。 |
| `description` | 是 | 顯示給 AI 代理。1–512 個字元。 |
| `run` | 命名命令 | 精確的 argv。1–32 個字串。用 `{arg}` 表示由 AI 代理填寫的值。 |
| `shell` | 工作區 | `true` 表示工作區條目。不能和 `run` 同時出現。 |
| `in` | 工作區：必要。命名命令：可選 | 起始目錄。一個字串；工作區也可以是 1–16 個字串的陣列。載入檔案時 `~/` 會展開為裝置使用者的主目錄。 |
| `timeout` | 否 | 時長：`[1-9][0-9]{0,3}[smh]`，最長 `24h`。預設 **`30m`**。 |
| `args` | 出現 `{arg}` 時 | 佔位符名稱 → 說明。每個佔位符都要有一項，每一項也都必須被用到。 |
| `env` | 否 | 最多 16 個環境變數名稱。除基本變數外，命令還會從常駐程式的環境中得到這些變數（見[環境變數](#環境變數)）。 |
| `network` | 否 | 只在裝置用 FinShield 限制命令時起作用。`true` 表示命令可以使用網路。預設 `false`。 |
| `read` | 否 | 只在裝置限制命令時起作用。命令可以額外讀取的資料夾，最多 16 個。絕對路徑或 `~/` 路徑。 |
| `write` | 否 | 只在裝置限制命令時起作用。命令可以額外讀寫的資料夾，最多 16 個。絕對路徑或 `~/` 路徑。 |
| `program` | 電腦使用 | 已安裝程式的絕對路徑，或載入時展開的 `~/…`。不能是 shell。不能和 `run`、`shell` 同時出現。 |
| `actions` | 電腦使用 | `screenshot`、`click`、`type`、`key` 中的一個或多個，不能重複。 |
| `interface` | 否 | `cli`（預設）或 `mcp`。只和 `program` 一起用。 |
| `argv` | 否 | 僅 CLI。動作 → 參數範本（1–16 個字串）。見[電腦使用](#電腦使用)。 |
| `mcp_args` | 否 | 僅 MCP。程式名稱之後的固定參數，最多 16 個。不是 shell 命令。 |
| `mcp_tool` | 否 | 僅 MCP。動作 → 該服務自己的工具名稱。預設就是動作名稱。 |

命名命令：

```toml
[[allow]]
name = "build_app"
description = "Build my app"
run = ["make", "build"]
in = "~/code/app"
timeout = "30m"

[[allow]]
name = "search_notes"
description = "Search my notes"
run = ["rg", "{query}"]
in = "~/Notes"
args = { query = "text to search for" }
```

工作區（AI 代理提供命令列；主人不必逐個列出建置工具）：

```toml
[[allow]]
name = "app_workspace"
description = "Build, test and edit my app"
shell = true
in = ["~/code/app"]
timeout = "30m"
```

工作區工具的參數是固定的：

| 參數 | 是否必要 | 意義 |
|---|---|---|
| `command` | 是 | 命令列。裝置用 `/bin/sh -c` 執行它。 |
| `cwd` | 否 | 起始目錄。必須是該條目 `in` 中的一個路徑。預設是第一個。 |

如果佔位符位於某個 argv 元素的開頭（`"{query}"`），以 `-` 開頭的值會被拒絕，回傳 `invalid_args`，因為程式會把這個值當成自己的選項。位於元素內部的佔位符（`"--regexp={pattern}"`）接受任何值。

沒有 FinShield 時，`in` 是起始目錄，不是隔離牆。shell 或工作區命令仍然可以存取該使用者帳戶能夠存取的任何內容。當檔案裡有工作區條目時，`fintetherd install` 會把這句提示印出一次，然後接受主人的選擇。FinShield 是另一個產品；用它啟動 `fintetherd connect` 時，它會限制命令的活動範圍（見[限制命令](#限制命令)）。

已列出的條目在被呼叫時就會執行，主人不在裝置旁也一樣。未列出的呼叫不會執行。這條路徑沒有逐次呼叫的主人核准。

### 電腦使用

電腦使用條目指定一個已安裝的程式，以及這個程式可以執行的動作。它既不是命名命令，也不是工作區。AI 代理不能選擇程式，也不能傳入 shell 命令。`fintetherd install` 不寫這種條目；編輯 `access.toml` 之後執行 `approve-access`。主人路徑的 `tools.toml` 不是退路，也沒有電腦使用這種條目。閘道器仍然只轉送 `list_devices` 和 `call_device_tool`。

程式的檔案名稱不能是 shell（`sh`、`bash`、`zsh`、`dash`、`ksh`、`fish`、`csh`、`tcsh`、`pwsh`、`powershell`、`cmd`、`cmd.exe`）。`argv` 和 `mcp_args` 拒絕這些名稱，以及 `-c`、`--command`、`-lc`、`-ic`。

`DISPLAY` 和 `WAYLAND_DISPLAY` 不在基本環境裡。程式需要圖形工作階段時，把它們寫進 `env`。

一次呼叫只執行一個動作，然後裝置停止該行程群組，包括程式自己啟動的行程。命令列程式應當自己結束。`interface` 為 `mcp` 時，裝置用 `mcp_args` 為這一次呼叫啟動程式，在 stdin 上寫入換行分隔的 JSON-RPC（一次 `initialize`、一次 `notifications/initialized`、一次 `tools/call`），讀到對應結果後停止行程。服務不會留在執行中。

`list_devices` 公布 `{條目}_{動作}`（例如 `desk_screenshot`）。條目自己的 `name` 不是工具，呼叫它回傳 `not_allowed`。每個公布的工具帶有 `computer: true`、`shell: false`、`confined: false`、`finshield: "unverified"`、`action`，以及固定的 `input_schema`。模式裡沒有的參數（包括 `program` 或 `command`）回傳 `invalid_args`，並且不會啟動程式。作為整個參數的佔位符不能以 `-` 開頭。

| 動作 | 參數 |
|---|---|
| `screenshot` | 無（`{}`） |
| `click` | `x` 和 `y`，0 到 100000 的整數；可選 `button`：`left`、`right` 或 `middle` |
| `type` | `text`，1–4000 個字元，不含 NUL |
| `key` | `key`，1–64 個 `[A-Za-z0-9_+-]` 字元 |

`interface = "cli"` 時，`[allow.argv]` 是已安裝程式實際接受的參數。佔位符是 `{output}`、`{x}`、`{y}`、`{button}`、`{text}`、`{key}`，並且只能用該動作允許的那些。點擊必須包含 `{x}` 和 `{y}`；輸入必須包含 `{text}`；按鍵必須包含 `{key}`。範本含有 `{button}` 而 AI 代理沒有給時，裝置使用 `left`。範本沒有 `{button}` 時，傳入 `button` 會得到 `invalid_args`。`{output}` 是裝置為這一次呼叫在暫存目錄裡建立的檔案，呼叫結束時刪除。省略 `argv` 時的預設值是 `screenshot --output {output}`、`click --x {x} --y {y}`、`type --text {text}`、`key --key {key}`。這些預設值並不適合每一個程式；請寫成該程式接受的參數。

`interface = "mcp"` 時，`[allow.mcp_tool]` 給出每個動作在該服務上的工具名稱。裝置傳送的參數是：`screenshot` 為 `{}`，`click` 為 `x`、`y` 和 `button`（預設 `left`），`type` 為 `text`，`key` 為 `key`。

截圖是影像，不是命令文字。裝置接受 PNG 或 JPEG：來自 `{output}` 檔案、stdout 上的原始影像位元組、整段 stdout 都是 PNG 或 JPEG 的 base64，或 MCP 結果裡的第一個影像區塊。這些位元組不會再作為文字回傳。其他 stdout（例如檔案截圖旁邊的 JSON）仍是文字。影像上限為 8 MiB。超過後呼叫停止，`error_code` 為 `image_limit`，影像被捨棄。文字串流仍是 1 MiB（`output_limit`）。

影像位元組走 `output` 訊框，`stream` 為 `image/png` 或 `image/jpeg`。裝置的結果訊框不攜帶影像。閘道器檢查魔數和 8 MiB 上限，然後在文字結果旁邊加上 MCP 內容區塊 `{ "type": "image", "data": "<base64>", "mimeType": "image/png" }` 或 `image/jpeg`。文字結果裡沒有這段 base64。閘道器稽核不保存影像。

裝置稽核在 `standard_call_started` 中寫入 `action`。`standard_call_finished` 寫入 `action` 和 `image_bytes`（只是長度，包括 0）。不保存截圖。

電腦使用不經由 FinShield 執行。受限行程能否截圖並傳送輸入尚未驗證。用 FinShield 啟動 `connect` 時，電腦使用呼叫回傳 `confinement_failed`，並且不會啟動程式。不用 FinShield 時，它以裝置使用者的帳戶執行，和其他不受限制的條目一樣。這裡不增加逐次呼叫的主人確認。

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

```toml
[[allow]]
name = "hands"
description = "This screen, one MCP call at a time"
program = "/usr/local/bin/open-computer-use"
actions = ["screenshot"]
interface = "mcp"
mcp_args = ["mcp"]

[allow.mcp_tool]
screenshot = "capture_display"
```

`mcp_tool` 必須是該服務實際公布的工具名稱。`capture_display` 是某一個服務在 macOS 上的工具，不是 FinTether 規定的名稱。在 Linux 上，同一程式的全桌面截圖是 CLI 命令 `screenshot`，應寫成 `interface = "cli"`。如何安裝該程式或 usecomputer，並從 AI 代理呼叫：[遠端電腦使用](computer-use.md)（英文）。

### 主人對檔案的核准

- `fintetherd install` 會把它寫出的檔案的 SHA-256 摘要記錄在 `<資料目錄>/access.approved`（權限 `0600`）。
- 當 `access.toml` 與這條紀錄不一致時，呼叫會被拒絕，回傳 `access_file_changed`，不會啟動任何行程。同樣的狀態下，`fintetherd connect` 拒絕啟動。
- `fintetherd approve-access --data-dir …` 會列出每個條目允許的內容，並要求確認。它需要終端機。正在執行的 `connect` 會在幾秒內發現新的核准並重新連線，讓 `list_devices` 顯示新的條目。
- 在這條規則之前安裝的裝置沒有紀錄。升級後執行一次 `approve-access`。
- 沒有 FinShield 時，工作區命令以主人的帳戶執行，可以同時改寫這兩個檔案。這條紀錄能阻止只改 `access.toml` 的修改生效；它不能代替限制命令。

### 環境變數

命令不會繼承 `fintetherd` 的環境。它得到 `PATH`、`HOME`、`USER`、`LOGNAME`、`SHELL`、`LANG`、`LANGUAGE`、`TZ`、`TERM`、`TMPDIR`、所有 `LC_*` 變數，以及條目 `env` 裡列出的名稱，並且只包含常駐程式已設定的那些。`env` 裡的名稱是 1–64 個 `[A-Za-z0-9_]` 字元，不能以數字開頭。

當 FinShield 限制命令時，這些值作為 `/usr/bin/env` 的參數傳入，在命令執行期間可以在裝置的行程清單裡看到。

### 限制命令

`fintetherd connect --execution-backend finsafe --finsafe-bin <路徑>`（或 `FINTETHER_EXECUTION_BACKEND=finsafe` 加 `FINSAFE_BIN`）會讓每個條目都經由 FinShield 執行。不帶這個參數時，命令不受限制，`connect` 會說明這一點。

在 FinShield 之下，命令：

- 只能寫入條目的 `in` 資料夾和 `write` 資料夾；
- 可以讀取系統資料夾、條目的 `read` 資料夾；在 Linux 上還可以讀取可寫資料夾所在的頂層目錄樹中的其餘內容，FinShield 內建憑證清單隱藏的部分除外；
- 不能讀取或修改裝置資料目錄（`access.toml`、`access.approved`、裝置權杖和金鑰、稽核日誌）；
- 沒有網路，除非條目設定了 `network = true`。

對資料夾的要求：每個都必須存在，不能是 `/`，也不能位於裝置資料目錄之內。FinShield 還會對命令隱藏每個可寫資料夾頂層的 `.env`、`.env.local` 和 `.env.production`；子資料夾裡的同名檔案仍可讀取。

裝置在出問題時拒絕執行，而不是放行：

- FinShield 缺失或無法使用時，`connect` 結束。
- 上線之前，`connect` 會經由 FinShield 執行一條測試命令。只有當這條命令進不了資料目錄、能寫入自己的資料夾、並且結束碼被正確回報時，裝置才會啟動。
- 無法被限制的呼叫回傳 `confinement_failed`，絕不會改為不受限制地執行。
- 電腦使用條目不受限制。帶上這個參數時，這類呼叫回傳 `confinement_failed`，並且不會啟動。見[電腦使用](#電腦使用)。

`list_devices` 裡的每個工具都會說明它是否受到限制（見 [MCP](#mcp)）。安裝和侷限：[FinShield and fintetherd](finshield.md)（英文）。

### 時限、輸出、結束碼

- 每次執行在自己的 `timeout` 到達時停止。結果是 `error_code: "timed_out"`、`timed_out: true`，以及停止前已經擷取的輸出。
- 每次執行都在自己的行程群組裡啟動。執行結束、逾時、達到輸出上限或被取消時，裝置會停止整個行程群組，包括命令啟動的背景工作。命令不能靠留下背景行程讓呼叫一直不結束。
- 當 AI 代理不再等待呼叫（它到閘道器的 HTTP 請求或事件串流結束）、綁定被撤銷，或裝置失去與閘道器的工作階段時，呼叫會被取消。閘道器通知裝置，裝置停止命令。被取消但仍有接收方的呼叫以 `error_code: "cancelled"` 結束。
- 一台裝置一次只執行一個呼叫。發給這台裝置的其他呼叫依序等待。
- 行程仍在執行時，stdout 和 stderr 就會發給 AI 代理（工具呼叫回應串流上的 MCP `notifications/message`）。最終結果會再次帶上已擷取的輸出，並在行程結束時帶上 `exit_code`。逾時沒有結束碼。
- 輸出是 UTF-8 文字。跨兩次讀取被拆開的字元會保持完整；不是有效 UTF-8 的位元組變成 `U+FFFD`。
- 每路文字輸出最多 1 MiB。超過後執行停止，`error_code` 為 `output_limit`。截斷點落在字元邊界上。
- 電腦使用的影像另有 8 MiB 上限。超過後呼叫停止，`error_code` 為 `image_limit`。見[電腦使用](#電腦使用)。
- 在裝置和閘道器之間，輸出只透過串流訊框傳送，每個訊框最多 4 KiB 文字；裝置的最後一個訊框只帶狀態，不帶輸出。閘道器用這些訊框拼出最終結果。序列化後超過 48,000 位元組的 `args` 會被拒絕，回傳 `invalid_args`。

## MCP

AI 代理帶著 bearer 權杖呼叫 `{閘道器來源}/mcp`。

`tools/list` 公布兩個閘道器工具：

- `list_devices` — 登記到這個 AI 代理的每一台裝置，包括離線的。每條包含 `device_id`、`display_name`、`status`（`online` 或 `offline`）、`last_seen_unix_ms`，以及裝置上次連線時的 `tools`。每個工具有 `name`、`description`、`input_schema`、`shell` 和 `confined`：裝置經由 FinShield 執行它時為 `true`。受限制的工具還帶有 `network`（`true` 或 `false`）。電腦使用工具還帶有 `computer: true`、`action` 和 `finshield: "unverified"`，並且 `confined` 始終為 `false`。
- `call_device_tool` — 一台裝置。參數：`device_id`、`tool`（允許清單裡的 `name`，電腦使用則是 `{條目}_{動作}`）、`args`（物件）。

結果：

| 情況 | `error_code` |
|---|---|
| 這個 AI 代理沒有綁定那台裝置 | `unbound` |
| 裝置沒有活動工作階段，或工作階段在結果到達前結束 | `offline` |
| 名稱不在 `access.toml` 裡 | `not_allowed` |
| 執行到達時限 | `timed_out` |
| 參數與條目不符 | `invalid_args` |
| 某一路文字輸出超過 1 MiB | `output_limit` |
| 電腦使用的影像超過 8 MiB | `image_limit` |
| 裝置上的 `access.toml` 缺失或無法解析 | `access_file_invalid` |
| `access.toml` 在主人核准之後被改動 | `access_file_changed` |
| FinShield 無法限制該命令，或沒有回報它的結果 | `confinement_failed` |
| 呼叫在完成前被停止 | `cancelled` |
| 呼叫執行期間綁定被撤銷 | `revoked` |
| 閘道器或裝置無法寫入稽核紀錄 | `audit_unavailable` |
| 裝置無法啟動該程式 | `unavailable` |
| 在 Windows 上呼叫了工作區條目，或 `.bat`、`.cmd` 程式 | `shell_unsupported` |

`call_device_tool` 不會一次發給多台裝置。要用多台裝置時，AI 代理按每個 `device_id` 分別呼叫。

## 稽核

兩端各自保存一份帶雜湊鏈的 JSON 行日誌。兩份日誌都不保存命令列、佔位符的值或輸出；參數只以摘要出現。兩端的 `call_id` 相同。

| 位置 | 檔案 | 紀錄 |
|---|---|---|
| 裝置 | `<資料目錄>/standard-audit/events.jsonl` | `standard_start`（限制方式、FinShield 版本、允許清單的摘要）、`standard_call_started`（`call_id`、`tool`、`args_digest`、`confinement`；電腦使用還有 `action`）、`standard_call_finished`（`duration_ms`、`exit_code`、`timed_out`、`error_code`、輸出大小；電腦使用還有 `action` 和 `image_bytes`，只是影像長度） |
| 閘道器 | 閘道器資料目錄下的 `owner-audit.jsonl` | `standard_call`，`result` 先是 `dispatched`，然後是 `completed`、某個錯誤碼、`offline`、`cancelled` 或 `revoked` 之一；`standard_revoke` |

如果閘道器寫不了 `dispatched` 紀錄，或裝置寫不了開始紀錄，呼叫會被拒絕，回傳 `audit_unavailable`。
