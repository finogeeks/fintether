# Remote computer use

FinTether does not ship a computer-use program. You install one on the computer the agent should see, name that program in `access.toml`, and approve the file. A remote agent then calls `list_devices` and `call_device_tool` on the gateway. The gateway only relays. `fintetherd` on the device runs one allowed action and then stops the program, including a local MCP server started for that call.

A screenshot comes back as an image (PNG or JPEG, at most 8 MiB). Click, type, and key do what that program's command does. The agent cannot choose the program, pass a shell command, or add a flag that the entry does not list.

This page shows two MIT-licensed programs as examples: [usecomputer](https://github.com/remorses/usecomputer) and [open-computer-use](https://github.com/opensymph/open-computer-use). Field limits are in the [Standard contract § Computer use](standard-contract.md#computer-use).

## Before you edit the allow-list

The device already has `fintetherd install` and a running `fintetherd connect`. Computer use does not run through FinShield. Start `connect` without `--execution-backend finsafe`. With that flag, every computer-use call returns `confinement_failed` and starts nothing, even when other entries on the same device are confined.

The program runs as the same user account as `fintetherd`, in that account's graphical session. On Linux it needs an X11 `DISPLAY` (XWayland is enough for usecomputer). On macOS it needs the permissions that program documents (Accessibility, and Screen Recording when it captures the screen). On Windows it needs an interactive desktop that is not locked.

`install` does not write a computer-use entry. You add it to `access.toml` yourself. `tools.toml` is not used.

Find the program with `command -v`, and put that absolute path in `program`. On Windows, point `program` at the `.exe`. A `.cmd` launcher is not run through a shell.

After every edit:

```sh
fintetherd approve-access --data-dir ~/.fintether
```

It prints what the entry allows and waits for yes. Until you answer yes, calls return `access_file_changed` and nothing starts. A running `connect` picks up the approval within a few seconds.

`fintetherd` does not pass its own environment through. A name in `env` is copied only when it is already set for the `connect` process. Put `DISPLAY` (Linux) or a program's own opt-in variable in the service environment, and list that name in `env`.

## What the agent calls

`list_devices` advertises one tool per action: `{entry}_{action}`, for example `desk_screenshot`. The entry name `desk` is not a tool. Each of these tools has `computer: true`, `shell: false`, `confined: false`, and `finshield: "unverified"`.

| Tool | `args` |
|---|---|
| `desk_screenshot` | `{}` |
| `desk_click` | `x` and `y`, integers from 0 to 100000. Optional `button`: `left`, `right`, or `middle`, and only if that entry's click arguments contain `{button}` |
| `desk_type` | `text`, 1–4000 characters, no NUL |
| `desk_key` | `key`, 1–64 characters from letters, digits, `_`, `+`, and `-` (so `Return` and `ctrl+s` fit; other punctuation does not) |

One call is one action. A value that fills a whole argument cannot start with `-`.

```json
{ "tool": "desk_screenshot", "args": {} }
```

```json
{ "tool": "desk_click", "args": { "x": 400, "y": 220 } }
```

```json
{ "tool": "desk_type", "args": { "text": "hello" } }
```

```json
{ "tool": "desk_key", "args": { "key": "ctrl+s" } }
```

`call_device_tool` also takes `device_id` from `list_devices`. A screenshot arrives as an MCP image content block next to the text result. The text result does not contain the image bytes. JSON that the program prints, such as usecomputer's `--json` line, stays text.

## usecomputer

[usecomputer](https://github.com/remorses/usecomputer) is a desktop CLI for macOS, Linux, and Windows. Install it on the device:

```sh
npm install -g usecomputer
command -v usecomputer
```

Its commands are `screenshot <file> --json`, `click -x <n> -y <n>`, `type <text>`, and `press <key>`. On macOS, grant Accessibility to the program that launches it (`fintetherd`, or the terminal you start `connect` from). On Linux, list `DISPLAY` and have it set for `connect`. On a Mac, omit `DISPLAY`.

```toml
[[allow]]
name = "desk"
description = "This screen, via usecomputer"
program = "/usr/local/bin/usecomputer"
actions = ["screenshot", "click", "type", "key"]
env = ["DISPLAY"]
timeout = "30s"

[allow.argv]
screenshot = ["screenshot", "{output}", "--json"]
click = ["click", "-x", "{x}", "-y", "{y}", "--button", "{button}"]
type = ["type", "{text}"]
key = ["press", "{key}"]
```

Replace `program` with the path `command -v` printed. `{output}` is a PNG file the device creates for that call and deletes when the call ends. `--json` stays on stdout as text beside the image.

usecomputer scales a screenshot so the longest edge is at most 1568 pixels, and its own click command expects `--coord-map` from that screenshot when the image is not the same size as the screen. This entry cannot carry a value from the previous call, so `--coord-map` is not in the click arguments. Click coordinates are screen pixels. When the screen's long edge is already within 1568 pixels they match the image. When the screen is larger, a click aimed at an image pixel will miss.

Scroll, drag, and window-scoped screenshot are commands of usecomputer. They are not FinTether actions, so this entry does not expose them.

## open-computer-use

[open-computer-use](https://github.com/opensymph/open-computer-use) is a local MCP server and CLI for macOS, Windows, and Linux. The MCP tools most agents use (`list_apps`, `get_app_state`, `click` by `element_index`, `type_text` with an `app` name) take fields FinTether does not send. Do not map `desk_click` onto that server's `click` tool. Use the whole-desktop CLI instead. It is the same shape on each platform:

```sh
npm install -g @opensymph/open-computer-use
command -v open-computer-use
open-computer-use screenshot --output shot.png
open-computer-use input click --x 960 --y 600
open-computer-use input type "hello"
open-computer-use input key ctrl+s
```

`screenshot` is read-only. `input` moves the real pointer and keyboard, and the program leaves it off until you set one variable in the environment of `fintetherd connect`:

| Device | Set this to `1`, and list it in `env` |
|---|---|
| Linux | `OPEN_COMPUTER_USE_ALLOW_GLOBAL_POINTER_FALLBACKS` |
| Windows | `OPEN_COMPUTER_USE_WINDOWS_ALLOW_FOREGROUND_INPUT` |
| macOS | `OPEN_COMPUTER_USE_MACOS_ALLOW_FOREGROUND_INPUT` |

Linux also needs `DISPLAY` in `env` when the session is not the default the program would find. Screenshot and click coordinates are the desktop pixels that program prints. This click line has no `{button}`. The agent must not send `button`; that call returns `invalid_args` and starts nothing.

```toml
[[allow]]
name = "desk"
description = "This screen, via open-computer-use"
program = "/usr/local/bin/open-computer-use"
actions = ["screenshot", "click", "type", "key"]
env = ["DISPLAY", "OPEN_COMPUTER_USE_ALLOW_GLOBAL_POINTER_FALLBACKS"]
timeout = "30s"

[allow.argv]
screenshot = ["screenshot", "--output", "{output}"]
click = ["input", "click", "--x", "{x}", "--y", "{y}"]
type = ["input", "type", "{text}"]
key = ["input", "key", "{key}"]
```

On Windows or macOS, keep the same `argv` and replace the `env` name with the variable from the table. On macOS, `open-computer-use doctor` is how that program asks for Accessibility and Screen Recording. Grant those to `fintetherd` if the capture or the keypress is refused.

### A macOS screenshot over MCP

On macOS the same program publishes `capture_display`, which captures one display and returns an image. That tool takes no required arguments, so it fits a screenshot entry. The device starts the server, sends one `tools/call`, and then stops it.

```toml
[[allow]]
name = "hands"
description = "One macOS display, via open-computer-use"
program = "/usr/local/bin/open-computer-use"
actions = ["screenshot"]
interface = "mcp"
mcp_args = ["mcp"]
timeout = "30s"

[allow.mcp_tool]
screenshot = "capture_display"
```

`capture_display` is that server's macOS tool, not a FinTether name. On Linux the whole-desktop capture is the CLI `screenshot` above, not an MCP tool. The server's other tools need an app name or an element index. This path cannot send those, so leave click, type, and key on the CLI entry.

## After it is approved

Ask the agent for one device and one action. `desk_screenshot` should return an image. `desk` on its own, or a tool you did not list, returns `not_allowed`.

The device log `<data-dir>/standard-audit/events.jsonl` records the action and `image_bytes` (the length). It does not record the screenshot, the typed text, or the key.
