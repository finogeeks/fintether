**English**

# First successful task

This page takes you from a working setup to one successful tool call: the agent runs one named command on your device and reads its output. It assumes you have done steps 1–5 of [Getting started](getting-started.md) (or the [Local trial](standard-quickstart.md)).

FinTether does not run an agent and does not keep a cloud agent running. An agent that is already running in the cloud, or on another computer, connects to your gateway. A command runs only while your device is online, bound to that agent, and the command is listed in that device's `access.toml`.

## 1. Put one entry on the device

The simplest first task is a named command that prints a file. Create the file on the device:

```sh
mkdir -p ~/fintether-first-task
echo "hello from my device" > ~/fintether-first-task/hello.txt
```

At `fintetherd install`, choose `2` (named commands) or `3` (both) and add:

| Prompt | Answer |
|---|---|
| `Command name:` | `read_hello` |
| `Command description:` | `Print hello.txt` |
| `Command argv, comma-separated:` | `cat,hello.txt` |
| `Starting directory (empty to skip):` | `~/fintether-first-task` |

If the device is already installed, add the entry to `access.toml` in its data folder instead, then run `fintetherd approve-access --data-dir <folder>` so the device accepts the edit:

```toml
[[allow]]
name = "read_hello"
description = "Print hello.txt"
run = ["cat", "hello.txt"]
in = "~/fintether-first-task"
```

The agent can run exactly `cat hello.txt` in that folder under the name `read_hello`, and nothing else under that name.

## 2. Check the device is connected

On the device, `fintetherd connect --data-dir <your data folder>` must be running. If it is not, the call in the next step comes back `offline`.

## 3. Ask the agent

> Using the fintether MCP tools, list my devices, then call `read_hello` on my device and show me the output.

The agent should:

1. Call `list_devices`. Each device has a `device_id`, a `status` (`online` or `offline`), and the tools it advertised.
2. Call `call_device_tool` with that `device_id`, `"tool": "read_hello"`, and `"args": {}`.
3. Receive `hello from my device` on stdout, then the result with `exit_code: 0`.

That is the first task. For a coding machine, a workspace entry works the same way: the agent passes `args.command`, for example `make test`, and reads the streamed output and the exit code.

## What has to stay online

| Component | During the call |
|---|---|
| `fintether-gateway` | Required. You run this process. |
| `fintetherd connect` on the device | Required. If it stops, or the computer sleeps, the call fails with `offline`. There is no queue. |
| The agent | Required, wherever you already run it. FinTether does not start or keep that process. |
| A browser or gateway page | Not required. Nothing is approved on the gateway. |

## What reaches the model

The command's output is the tool result. The agent sends that result to **its** model as part of the conversation. FinTether does not call a model and does not have a model account. "The file stays on the device" means the device reads it there; the bytes in the tool result still go to the agent, and from the agent to the model provider it uses.

## When it fails

| Result | What to do |
|---|---|
| `offline` | Start `fintetherd connect` on the device with the same `--data-dir` |
| `not_allowed` | The name is not in that device's `access.toml`. Check the spelling, or add the entry on the device |
| `unbound` | That device is not bound to this agent. Bind it with a binding code ([Getting started § Later](getting-started.md#later-more-computers-and-new-sign-ins)) |
| `invalid_args` | The arguments do not fit the entry. A named command takes only the placeholders declared in `args` |
| `access_file_invalid` | `access.toml` is missing or does not parse. Fix it on the device ([fields](standard-contract.md#allow-list-file)) |
| `timed_out` | The command ran past its `timeout` (default `30m`) |
| The agent cannot sign in | See [Connect an agent § Troubleshooting](connect-an-agent.md#troubleshooting) |
