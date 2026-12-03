# I01 controllable first-task check (2026-12-03)

Who: Cursor cloud agent (this session), on the repository workspace.

Host: Linux x86_64.

Tested commit: `d304301725ec9d9d39969baefc4b3992b608469e`.

Release binaries: `finogeeks/fintether` v0.1.1, checked against that release's `SHA256SUMS`.

This note was added after that commit. It does not change the scripts or binaries that were run.

| Check | Result |
|---|---|
| Release-binary first-task script | pass |
| Offline preflight script test | pass |
| Device-directory unit test | pass |
| Manual Cursor check | not run |
| macOS | not run (no GitHub-hosted macOS runner, and not run on a Mac in this session) |
| Public VPS, Let's Encrypt, systemd as PID 1, approval-gated write, revoke | not run |

## Command 1

```sh
git rev-parse HEAD
```

Output: `d304301725ec9d9d39969baefc4b3992b608469e`. Pass (identity only).

## Command 2

```sh
FINTETHER_ATTEMPT_LOG=/tmp/fintether-first-task-attempt.txt bash scripts/first-task-check.sh
```

Working directory: repository root. Result: pass (exit 0).

It downloaded `fintether-gateway-v0.1.1-linux-x64.tar.gz` and `fintetherd-v0.1.1-linux-x64.tar.gz`, verified `SHA256SUMS`, and ran them from a temporary directory as the current user. Test CA. Loopback ports. Created an owner. Paired with a pty. Connected. Preflight reported `fixture_missing` and `pairing.json` was unchanged. Added `hello.txt`. Granted `fs_read` only. `list_devices` showed that device online and callable. `fs_read` returned `hello from my device`. A second read used the same `pairing.json`.

This is not `install-gateway.sh` as root, not a public DNS name, and not Cursor or Codex.

Attempt record printed by the script:

```
kind=automated_scripted_oauth_client
who=cursor-cloud-agent
host=Linux x86_64
release=v0.1.1
repo=finogeeks/fintether
git_head=d304301725ec9d9d39969baefc4b3992b608469e
result=pass
failure_point=none_after_intentional_fixture_missing
assistance_requests=0
seconds_script_start_to_exit=2.790
seconds_script_start_to_fixture_read=2.721
seconds_binaries_ready_to_fixture_read=1.541
proposed_target=none
notes=v0.1.1 fintetherd connect did not print shared read directory; preflight accepted the configured --read-root. The consent paragraph id=first-task-visibility is in this source tree and is not in the v0.1.1 gateway binary.
exit_code=0
```

These durations are measurements of this script on this machine. They are not a proposed target and not a person's time to first task. The download of the two release archives is inside the 2.721 s figure. No other attempt was timed.

## Command 3

```sh
bash scripts/tests/test_first_task_preflight.sh
```

Result: pass (exit 0). The output ended with `first-task preflight tests passed`.

Cases: `not_paired`, `connect_not_running`, resume hint without printing the device token, `policy_not_private`, `fixture_missing`, a v0.1.1 connect line without a directory line, a matching directory line, a mismatched latest directory line, and `gateway_unreachable` to `https://127.0.0.1:1`.

## Command 4

```sh
cargo test -p fintetherd shared_directory_notice_names_roots_and_keeps_write_approval -- --test-threads=8
```

Result: pass.

```
test pairing_cli::connection::read::tests::shared_directory_notice_names_roots_and_keeps_write_approval ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 163 filtered out
```

This test compiles this commit's `fintetherd`. It does not run the published v0.1.1 binary. v0.1.1 connect does not print `shared read directory`. That line is in this commit and was not part of command 2.

## Not measured

Time for a person, on macOS, using Cursor or Codex, from a clean environment to the first read: unmeasured. No such attempt was observed.
