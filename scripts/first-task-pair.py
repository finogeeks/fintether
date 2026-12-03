#!/usr/bin/env python3
"""Drive `fintetherd pair` on a pty. The pairing code is read from a file, not argv."""

import os
import select
import sys
import time


def main() -> None:
    if len(sys.argv) != 4:
        sys.exit("usage: first-task-pair.py BINARY DATA_DIR ORIGIN")
    binary, data_dir, origin = sys.argv[1:4]
    code_path = os.environ.get("FINTETHER_PAIR_CODE_FILE", "")
    if not code_path:
        sys.exit("pair: FINTETHER_PAIR_CODE_FILE is required")
    with open(code_path, encoding="utf-8") as handle:
        code = handle.read().strip()
    if not code:
        sys.exit("pair: empty pairing code file")

    pid, fd = os.forkpty()
    if pid == 0:
        os.execv(binary, [binary, "pair", "--data-dir", data_dir])

    collected = b""

    def read_until(needle: bytes, timeout: float) -> bool:
        nonlocal collected
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            ready, _, _ = select.select([fd], [], [], 0.2)
            if not ready:
                continue
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                return False
            if not chunk:
                return False
            collected += chunk
            if needle in collected:
                return True
        return False

    def redact(text: str) -> str:
        return text.replace(code, "[redacted-pairing-code]")

    def fail(message: str) -> None:
        sys.stderr.write(redact(collected.decode(errors="replace")[-800:]))
        sys.stderr.write("\n")
        sys.exit(message)

    if not read_until(b"Gateway address:", 25):
        fail("pair: no gateway prompt")
    os.write(fd, (origin + "\n").encode())
    if not read_until(b"Pairing code:", 25):
        fail("pair: no code prompt")
    os.write(fd, (code + "\n").encode())
    if not read_until(b"Pair this device?", 25):
        fail("pair: no confirm prompt")
    os.write(fd, b"yes\n")

    end = time.monotonic() + 25
    status = None
    while time.monotonic() < end:
        ready, _, _ = select.select([fd], [], [], 0.2)
        if ready:
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                chunk = b""
            if chunk:
                collected += chunk
        done, status = os.waitpid(pid, os.WNOHANG)
        if done:
            break
    else:
        os.kill(pid, 15)
        fail("pair: timed out")
    if status is None:
        _, status = os.waitpid(pid, 0)
    if b"Paired." not in collected:
        fail("pair: did not report Paired")
    if os.waitstatus_to_exitcode(status) != 0:
        fail("pair: nonzero exit")
    print("paired")


if __name__ == "__main__":
    main()
