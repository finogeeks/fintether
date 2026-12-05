#!/usr/bin/env python3
"""Print workspace package names to run clippy for on a PR (changed crates + dependents)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path


def workspace_root() -> Path:
    return Path(__file__).resolve().parents[2]


def load_metadata(root: Path) -> dict:
    out = subprocess.check_output(
        ["cargo", "metadata", "--format-version", "1"],
        cwd=root,
        text=True,
    )
    return json.loads(out)


def workspace_packages(meta: dict) -> dict[str, str]:
    """Map package name -> manifest directory path (posix relative to root)."""
    root = workspace_root()
    out: dict[str, str] = {}
    for pkg in meta["packages"]:
        manifest = Path(pkg["manifest_path"])
        try:
            rel = manifest.parent.relative_to(root)
        except ValueError:
            continue
        out[pkg["name"]] = rel.as_posix()
    return out


def reverse_dependents(meta: dict) -> dict[str, set[str]]:
    """For each package name, workspace members that depend on it (directly)."""
    names = {p["name"] for p in meta["packages"]}
    rev: dict[str, set[str]] = {n: set() for n in names}
    for pkg in meta["packages"]:
        dependent = pkg["name"]
        for dep in pkg.get("dependencies", []):
            if dep["name"] in names:
                rev[dep["name"]].add(dependent)
    return rev


def expand_dependents(seed: set[str], rev: dict[str, set[str]]) -> set[str]:
    work = list(seed)
    seen = set(seed)
    while work:
        cur = work.pop()
        for dep in rev.get(cur, ()):
            if dep not in seen:
                seen.add(dep)
                work.append(dep)
    return seen


def changed_files(base: str, head: str, root: Path) -> list[str]:
    out = subprocess.check_output(
        ["git", "diff", "--name-only", f"{base}...{head}"],
        cwd=root,
        text=True,
    )
    return [line.strip() for line in out.splitlines() if line.strip()]


def path_triggers_whole_workspace(norm: str) -> bool:
    if norm in ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml"):
        return True
    if norm in ("rustfmt.toml", ".rustfmt.toml", "clippy.toml", ".clippy.toml"):
        return True
    if norm.startswith(".github/workflows/ci.yml"):
        return True
    if norm.startswith(".cargo/"):
        return True
    return False


def crates_from_paths(
    paths: list[str],
    pkg_dirs: dict[str, str],
    all_names: set[str],
) -> set[str]:
    if not paths:
        return set()
    touched: set[str] = set()
    for path in paths:
        norm = path.replace("\\", "/")
        if path_triggers_whole_workspace(norm):
            return set(all_names)
        for name, prefix in pkg_dirs.items():
            if prefix == ".":
                continue
            if norm == prefix or norm.startswith(prefix + "/"):
                touched.add(name)
    return touched


def main() -> int:
    root = workspace_root()
    base = os.environ.get("CI_BASE_SHA") or os.environ.get("GITHUB_BASE_SHA")
    head = os.environ.get("CI_HEAD_SHA") or os.environ.get("GITHUB_SHA")
    if not base or not head:
        print("affected-crates: need CI_BASE_SHA and CI_HEAD_SHA", file=sys.stderr)
        return 1

    meta = load_metadata(root)
    pkg_dirs = workspace_packages(meta)
    all_names = set(pkg_dirs)
    rev = reverse_dependents(meta)

    paths = changed_files(base, head, root)
    seed = crates_from_paths(paths, pkg_dirs, all_names)
    if not seed:
        print("", end="")
        return 0

    affected = expand_dependents(seed, rev)
    ordered = sorted(affected)
    print(" ".join(ordered))
    print(
        f"affected-crates: {','.join(ordered)} (seed: {','.join(sorted(seed))})",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())