---
name: fintetherd-access
description: Interview the device owner on what a remote agent may run, draft or explain access.toml (named commands, workspace, or both) from the real schema, and apply changes only after explicit owner approval on the device.
platforms:
  - macos
  - linux
---

# Device access (`access.toml`)

You help the **device owner** decide what their **remote agent** may run on **this Mac or Linux computer**, and how to write or change the allow-list file. You are usually on the device (local agent or SSH). The device daemon is **`fintetherd`**; it holds `access.toml` and runs only listed entries.

Human overview: [docs/agent-setup.md](../../docs/agent-setup.md). Field reference: [docs/standard-contract.md § Allow-list file](../../docs/standard-contract.md#allow-list-file). Install flow: [skills/fintetherd-setup/SKILL.md](../fintetherd-setup/SKILL.md).

## When to use this skill

- **Before `fintetherd install`**, when the owner must choose workspace (`1`), named commands (`2`), or both (`3`), and name folders or exact commands.
- **After install**, whenever the owner wants to add, remove, or narrow what the remote agent may run on this device.

## Interview the owner (plain words)

Ask what jobs the remote agent should do on **this** computer, not in the abstract:

1. **Tasks** — build or test a project, search notes, run one script, deploy, and so on.
2. **Folders** — which paths matter (for example `~/code/myapp`). Only paths the owner is willing to expose.
3. **Exact commands** — if the work is always the same argv (for example `make build`, `cargo test`), list them.
4. **Open-ended shells** — does the agent truly need to run arbitrary command lines in those folders, or will named commands cover the work?

**Recommend the narrowest option that still does the job:** prefer **named commands** over **workspace** (`shell = true`) when the owner can name fixed commands. Workspace is for when the agent must run varied build/test/edit lines the owner cannot enumerate up front.

## Risks (say this honestly)

- Each `[[allow]]` entry is one tool name the remote agent may call. Anything **not** listed is **refused on the device** (`not_allowed`), even if the gateway forwarded the call.
- For **workspace** entries, `in` is a **starting directory**, not a confinement wall. The device runs the agent's command as `/bin/sh -c` with that starting directory; the command can still reach anything the **user account** running `fintetherd` can reach.
- **FinShield** ([github.com/finogeeks/finsafe](https://github.com/finogeeks/finsafe)) is a separate, optional product that can confine how commands run. It is highly recommended when workspace access is broad. When the owner starts `fintetherd connect --execution-backend finsafe --finsafe-bin <path>`, every entry runs confined: it can write only in its `in` and `write` folders, cannot reach the device data folder, and has no network unless the entry sets `network = true`. This is tested on Linux, not yet on macOS ([docs/finshield.md](../../docs/finshield.md)).
- A command does **not** inherit the environment of `fintetherd`. It gets a base set (`PATH`, `HOME`, `USER`, `LOGNAME`, `SHELL`, `LANG`, `LANGUAGE`, `TZ`, `TERM`, `TMPDIR`, `LC_*`) plus the names in the entry's `env`.
- For a named command, a `{placeholder}` that is a whole argument refuses values that start with `-` (`invalid_args`). Write `"--flag={value}"` in `run` when the value belongs to an option.

## File location and shape

- Path: `<data-dir>/access.toml` (same `--data-dir` as install; often `$HOME/.fintether/access.toml`).
- Mode **`0600`**, owned by the user running `fintetherd`. Group- or world-readable files are rejected (`access_file_invalid`).
- Top level: array of entries under **`[[allow]]`** (TOML key `allow`). **1 to 32** entries. Unknown top-level fields are rejected.
- The device **re-reads the file on every tool call** (`call_device_tool` → device `execute`) and uses it **only while it matches the content the owner approved**. After any edit the owner must run `fintetherd approve-access --data-dir <dir>` at a terminal and answer the prompt themselves; until then every call returns **`access_file_changed`** and nothing runs. You do not need to restart `fintetherd connect`; it reconnects by itself within a few seconds of the approval. `list_devices` still shows each tool's name, description, and input schema from the **last** time the device connected; if you add a new entry, reconnect or wait for the next session refresh so the agent's tool list matches (calls to new names still work once the file parses).

### Fields (only these — match the parser)

| Field | Named command | Workspace (`shell = true`) |
|---|---|---|
| `name` | Required. `[A-Za-z0-9_-]`, 1–64 chars, unique in file | Same |
| `description` | Required. 1–512 chars, shown to the agent | Same |
| `run` | Required. 1–32 strings (exact argv). `{placeholder}` for agent-filled args | Must **not** be set |
| `shell` | Omit or false | Must be `true` |
| `in` | Optional. One starting directory (string). `~/` expands to the device user's `$HOME` when loaded | Required. String **or** array of **1–16** directory strings |
| `timeout` | Optional. Default **`30m`**. Pattern: digits + `s`, `m`, or `h`; 1s–24h | Same |
| `args` | Required when `{name}` appears in `run`. Map placeholder → description (1–256 chars). Every placeholder in `run` must appear in `args`, and every `args` key must be used | Must be empty / omitted |
| `env` | Optional. Up to 16 environment variable names passed on from the daemon's environment | Same |
| `network` | Optional. Only used under FinShield. `true` allows network access. Default `false` | Same |
| `read` | Optional. Only used under FinShield. Up to 16 extra readable folders (absolute or `~/`) | Same |
| `write` | Optional. Only used under FinShield. Up to 16 extra readable and writable folders (absolute or `~/`) | Same |

Named commands cannot use more than one `in` path. Workspace entries cannot have `run` or `args`.

### Workspace call arguments (fixed by the device)

When the agent calls a workspace entry, `args` must be a JSON object with:

| Argument | Required | Meaning |
|---|---|---|
| `command` | yes | Command line string (run as `/bin/sh -c`) |
| `cwd` | no | Starting directory; must be one of the entry's `in` paths. Defaults to the first `in` path |

### Worked examples

**Named commands only**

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

**Workspace only**

```toml
[[allow]]
name = "app_workspace"
description = "Build, test and edit my app"
shell = true
in = ["~/code/app"]
timeout = "30m"
```

**Both** (workspace plus named commands in the same file)

```toml
[[allow]]
name = "app_workspace"
description = "Build, test and edit my app"
shell = true
in = ["~/code/app"]

[[allow]]
name = "build_app"
description = "Build my app"
run = ["make", "build"]
in = "~/code/app"
```

These examples match the repository tests and install renderer; validate edits by ensuring the file still parses (see changing access below).

## Changing access later

1. Read the current `$FINTETHER_DATA_DIR/access.toml` (or the owner's `--data-dir`).
2. Interview the owner if requirements changed. Draft the **full new file** or a clear diff.
3. Explain what **widens** access (new names, workspace, extra folders, broader `{query}` placeholders) vs **narrows** (remove entries, drop workspace, fewer folders).
4. **Stop.** Apply only after the owner explicitly says yes (for example "apply it" / "yes, write that").
5. **Backup** the previous file (for example `access.toml.bak.<date>` in the same directory, mode `0600`).
6. Write the new content with mode **`0600`** (same as `fintetherd install`). On Unix, use a create/truncate write that sets `0600`; fix permissions with `chmod 600` if the owner edited by hand.
7. Ask the owner to run `fintetherd approve-access --data-dir <dir>` in their own terminal. It prints what every entry allows and asks `Approve this allow-list? [y/N]:`. **The owner answers; you never do.** It needs a real terminal and refuses piped input.
8. After the approval, the **next** `call_device_tool` uses the new file. Before it, calls return **`access_file_changed`**. If the file is missing or does not parse, calls return **`access_file_invalid`** until fixed.

## Forbidden

- **Widening your own access** — if you are the same agent that calls this device, do not add entries, workspace folders, or commands that benefit you without the owner's explicit yes on the device.
- **`pairing.json`** — never print or paste it; it holds the device token.
- **`access.approved`** — never write, copy or delete it, and never run `fintetherd approve-access` for the owner (for example through a pseudo-terminal). It is the owner's record of what they agreed to.
- **`fintetherd install` prompts** — never answer gateway address, codes, workspace warning, or bind confirmation for the owner ([fintetherd-setup](../fintetherd-setup/SKILL.md)).
- **Remote self-grant** — do not use FinTether's own `call_device_tool` on this device to edit `access.toml` or widen access. The owner approves changes **on the device** (local edit or an agent session the owner controls there).
- **`FINTETHER_INSECURE_*`** — never set or suggest bypassing TLS verification.
- **Invented fields** — do not add keys the parser does not accept (`deny_unknown_fields` on each entry).

## Verify the change took effect

Have the owner's **remote agent** (signed in to the same gateway):

1. Call **`list_devices`** — device should show `status: online` while `fintetherd connect` runs.
2. Call **`call_device_tool`** with an **allowed** `tool` name and valid `args` — run should succeed (streaming output, then exit code or documented error such as `timed_out`).
3. Call **`call_device_tool`** with a name **not** in `access.toml` — result should have **`error_code: "not_allowed"`** and must not start a process on the device.

If step 2 fails with `access_file_invalid`, fix permissions (`0600`, owner), syntax, or field rules on the device. If it fails with `access_file_changed`, the owner has not approved the edit yet.

## Rollback

Restore the backup file to `access.toml`, mode `0600`. If it is byte-for-byte the file the owner last approved, the next call uses it. Otherwise the owner runs `fintetherd approve-access` again.