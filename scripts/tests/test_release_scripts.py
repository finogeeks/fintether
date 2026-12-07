#!/usr/bin/env python3
"""Offline unit tests for hybrid release scripts (author verification; not independent QA)."""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
import urllib.parse
import zipfile
from collections.abc import Callable
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))

from release_common import (  # noqa: E402
    assert_draft_release_matches,
    assert_release_metadata_matches,
    assert_sha256sums_lists_exactly,
    download_named_release_asset,
    download_release_asset,
    download_release_assets,
    expected_complete_asset_names,
    expected_hosted_asset_names,
    expected_pre_attach_hosted_asset_names,
    fetch_draft_release,
    hosted_payload_asset_names,
    normalize_sha,
    normalize_version,
    release_metadata,
    sha256sums_preserving_existing,
    tag_for_version,
    validate_complete_assets_dir,
    validate_hosted_assets_dir,
    verify_sha256sums,
    verify_sha256sums_present_files,
    write_release_metadata,
    write_sha256sums,
)


def load_script(name: str):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


SHA_A = "a" * 40
SHA_B = "b" * 40
VER = "0.1.0"
REPO = "finogeeks/fintether"


def make_paginated_releases_runner(
    pages: dict[int, list[dict]],
    *,
    asset_payloads: dict[int, bytes] | None = None,
) -> tuple[Callable[..., bytes], list[list[str]]]:
    """Fake gh api runner for paginated release list and optional asset byte downloads."""
    calls: list[list[str]] = []
    asset_payloads = asset_payloads or {}

    def run(args: list[str], input_bytes: bytes | None = None) -> bytes:
        calls.append(list(args))
        if not args:
            raise RuntimeError("empty gh api args")
        path = args[-1] if args[-1].startswith("repos/") else args[0]
        if "/releases/assets/" in path:
            asset_id = int(path.rsplit("/", 1)[-1])
            return asset_payloads.get(asset_id, f"asset-{asset_id}".encode())
        if "/releases" in path and "?" in path:
            qs = path.split("?", 1)[1]
            params = urllib.parse.parse_qs(qs)
            page = int((params.get("page") or ["1"])[0])
            return json.dumps(pages.get(page, [])).encode()
        raise RuntimeError(f"unexpected gh api call: {args!r}")

    return run, calls


def write_linux_hosted_fixture(d: Path, *, version: str = VER, sha: str = SHA_A) -> None:
    """Legacy Linux/docker hosted draft before macOS attach (attach helper tests)."""
    (d / f"fintether-gateway-v{version}-linux-amd64.docker.tar").write_bytes(b"docker-amd64")
    (d / f"fintether-gateway-v{version}-linux-arm64.docker.tar").write_bytes(b"docker-arm64")
    (d / f"fintether-gateway-v{version}-linux-x64.tar.gz").write_bytes(b"gw-x64")
    (d / f"fintether-gateway-v{version}-linux-arm64.tar.gz").write_bytes(b"gw-arm64")
    (d / f"fintetherd-v{version}-linux-x64.tar.gz").write_bytes(b"linux-daemon")
    meta = release_metadata(
        version=version,
        sha=sha,
        image_ref=f"fintether-gateway:{version}",
        image_archive=f"fintether-gateway-v{version}-linux-amd64.docker.tar",
    )
    meta["image_archives"] = {
        "linux/amd64": f"fintether-gateway-v{version}-linux-amd64.docker.tar",
        "linux/arm64": f"fintether-gateway-v{version}-linux-arm64.docker.tar",
    }
    meta["gateway_binary_archives"] = [
        f"fintether-gateway-v{version}-linux-x64.tar.gz",
        f"fintether-gateway-v{version}-linux-arm64.tar.gz",
    ]
    meta["linux_device_archive"] = f"fintetherd-v{version}-linux-x64.tar.gz"
    write_release_metadata(d / "release-metadata.json", meta)
    # Sums for Linux-hosted only (pre-attach); not a full validate_hosted_assets_dir set.
    write_sha256sums(d)


def write_hosted_fixture(d: Path, *, version: str = VER, sha: str = SHA_A) -> None:
    write_linux_hosted_fixture(d, version=version, sha=sha)
    (d / f"fintetherd-v{version}-macos-arm64.tar.gz").write_bytes(b"mac-daemon")
    (d / f"fintetherd-v{version}-windows-x64.zip").write_bytes(b"win-daemon")
    (d / "install-gateway.sh").write_text("#!/bin/sh\n# fixture\n", encoding="utf-8")
    (d / "install-windows.ps1").write_text("# fixture\n", encoding="utf-8")
    (d / "install-fintetherd.cmd").write_text("@echo fixture\n", encoding="utf-8")
    meta = json.loads((d / "release-metadata.json").read_text(encoding="utf-8"))
    meta["macos_device_archive"] = f"fintetherd-v{version}-macos-arm64.tar.gz"
    meta["windows_device_archive"] = f"fintetherd-v{version}-windows-x64.zip"
    write_release_metadata(d / "release-metadata.json", meta)
    write_sha256sums(d)


def write_complete_fixture(d: Path, *, version: str = VER, sha: str = SHA_A) -> None:
    write_hosted_fixture(d, version=version, sha=sha)


def hosted_release_fixture(hosted: Path, *, release_id: int = 463564640, linux_only: bool = False):
    if linux_only:
        write_linux_hosted_fixture(hosted)
    else:
        write_hosted_fixture(hosted)
    names = (
        expected_pre_attach_hosted_asset_names(VER) if linux_only else expected_hosted_asset_names(VER)
    )
    assets = [{"id": 100 + i, "name": n} for i, n in enumerate(names)]
    sums_id = next(a["id"] for a in assets if a["name"] == "SHA256SUMS")
    release = {
        "id": release_id,
        "tag_name": "v0.1.0",
        "draft": True,
        "target_commitish": SHA_A,
        "assets": assets,
    }
    return release, sums_id, (hosted / "SHA256SUMS").read_bytes()


def run_gh_sums_only(sums_id: int, sums_bytes: bytes, calls: list):
    """Serve only SHA256SUMS; fail the test if any other asset is downloaded."""

    def run(args: list[str], input_bytes: bytes | None = None) -> bytes:
        calls.append(list(args))
        path = args[-1] if args else ""
        if f"releases/assets/{sums_id}" in path:
            return sums_bytes
        if "/releases/assets/" in path:
            raise AssertionError(f"must not download non-sums asset: {args!r}")
        if args and args[0] == "--method" and args[1] == "DELETE":
            return b""
        if args and args[0] == "--method" and args[1] == "POST":
            return json.dumps({"ok": True, "id": 1}).encode()
        raise AssertionError(f"unexpected gh api call: {args!r}")

    return run


class ReleaseCommonTests(unittest.TestCase):
    def test_normalize_version_rejects_v_prefix(self):
        with self.assertRaises(ValueError):
            normalize_version("v0.1.0")

    def test_normalize_version_rejects_latest(self):
        with self.assertRaises(ValueError):
            normalize_version("latest")

    def test_normalize_sha_requires_40_hex(self):
        with self.assertRaises(ValueError):
            normalize_sha("abc")

    def test_expected_hosted_assets_include_gateway_bootstrap(self):
        names = expected_hosted_asset_names(VER)
        self.assertIn("install-gateway.sh", names)
        self.assertIn("install-windows.ps1", names)

    def test_checksum_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            write_hosted_fixture(d)
            verify_sha256sums(d)

    def test_checksum_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            write_hosted_fixture(d)
            (d / f"fintether-gateway-v{VER}-linux-amd64.docker.tar").write_bytes(b"tampered")
            with self.assertRaises(ValueError):
                verify_sha256sums(d)

    def test_checksum_rejects_unlisted_payload(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            write_hosted_fixture(d)
            (d / "extra.zip").write_bytes(b"x")
            with self.assertRaises(ValueError) as ctx:
                verify_sha256sums(d)
            self.assertIn("missing from SHA256SUMS", str(ctx.exception))

    def test_assert_draft_rejects_published(self):
        rel = {"tag_name": "v0.1.0", "draft": False, "target_commitish": SHA_A}
        with self.assertRaises(ValueError):
            assert_draft_release_matches(rel, version="0.1.0", sha=SHA_A)

    def test_assert_draft_rejects_wrong_sha(self):
        rel = {"tag_name": "v0.1.0", "draft": True, "target_commitish": SHA_B}
        with self.assertRaises(ValueError):
            assert_draft_release_matches(rel, version="0.1.0", sha=SHA_A)

    def test_metadata_sha_mismatch(self):
        meta = release_metadata(
            version=VER,
            sha=SHA_A,
            image_ref="fintether-gateway:0.1.0",
            image_archive="fintether-gateway-v0.1.0-linux-amd64.docker.tar",
        )
        with self.assertRaises(ValueError) as ctx:
            assert_release_metadata_matches(meta, version=VER, sha=SHA_B)
        self.assertIn("source_commit_sha", str(ctx.exception))


class FetchDraftReleaseTests(unittest.TestCase):
    def _draft(self, sha: str, *, rid: int = 1) -> dict:
        return {
            "id": rid,
            "tag_name": tag_for_version(VER),
            "draft": True,
            "target_commitish": sha,
            "assets": [],
        }

    def test_finds_draft_on_later_page(self):
        tag = tag_for_version(VER)
        want = self._draft(SHA_A, rid=99)
        filler = [
            {"id": 1000 + i, "tag_name": f"v0.0.{i}", "draft": bool(i % 2), "target_commitish": SHA_B}
            for i in range(100)
        ]
        pages = {
            1: filler,
            2: [
                {"id": 3, "tag_name": tag, "draft": True, "target_commitish": SHA_B},
                want,
            ],
        }
        run, calls = make_paginated_releases_runner(pages)
        got = fetch_draft_release(REPO, version=VER, sha=SHA_A, run=run)
        self.assertEqual(got["id"], 99)
        self.assertEqual(len(calls), 2)

    def test_ignores_published_release_with_same_tag(self):
        tag = tag_for_version(VER)
        want = self._draft(SHA_A, rid=7)
        pages = {
            1: [
                {"id": 1, "tag_name": tag, "draft": False, "target_commitish": SHA_A},
                want,
            ]
        }
        run, _ = make_paginated_releases_runner(pages)
        got = fetch_draft_release(REPO, version=VER, sha=SHA_A, run=run)
        self.assertEqual(got["id"], 7)

    def test_rejects_draft_with_wrong_sha(self):
        tag = tag_for_version(VER)
        pages = {
            1: [{"id": 1, "tag_name": tag, "draft": True, "target_commitish": SHA_B}],
        }
        run, _ = make_paginated_releases_runner(pages)
        with self.assertRaises(ValueError) as ctx:
            fetch_draft_release(REPO, version=VER, sha=SHA_A, run=run)
        self.assertIn("no draft release found", str(ctx.exception))

    def test_rejects_zero_matches(self):
        pages = {1: [{"id": 1, "tag_name": "v9.9.9", "draft": True, "target_commitish": SHA_A}]}
        run, _ = make_paginated_releases_runner(pages)
        with self.assertRaises(ValueError) as ctx:
            fetch_draft_release(REPO, version=VER, sha=SHA_A, run=run)
        self.assertIn("no draft release found", str(ctx.exception))

    def test_rejects_ambiguous_duplicate_matches(self):
        tag = tag_for_version(VER)
        pages = {
            1: [
                {"id": 1, "tag_name": tag, "draft": True, "target_commitish": SHA_A},
                {"id": 2, "tag_name": tag, "draft": True, "target_commitish": SHA_A},
            ],
        }
        run, _ = make_paginated_releases_runner(pages)
        with self.assertRaises(ValueError) as ctx:
            fetch_draft_release(REPO, version=VER, sha=SHA_A, run=run)
        self.assertIn("ambiguous draft releases", str(ctx.exception))

    def test_download_assets_by_id(self):
        release = {
            "assets": [
                {"id": 11, "name": "SHA256SUMS"},
                {"id": 12, "name": "fintether-gateway-v0.1.0-linux-x64.tar.gz"},
                {"id": 13, "name": "notes.txt"},
            ]
        }
        run, calls = make_paginated_releases_runner(
            {1: []},
            asset_payloads={11: b"sums-bytes", 12: b"tar-bytes"},
        )
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp)
            download_release_assets(release, REPO, dest, run=run)
            self.assertEqual((dest / "SHA256SUMS").read_bytes(), b"sums-bytes")
            self.assertEqual(
                (dest / "fintether-gateway-v0.1.0-linux-x64.tar.gz").read_bytes(),
                b"tar-bytes",
            )
            self.assertFalse((dest / "notes.txt").exists())
        self.assertTrue(any("releases/assets/11" in " ".join(c) for c in calls))


class CreateDraftTests(unittest.TestCase):
    def test_missing_asset_rejected(self):
        mod = load_script("create-draft-release")
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            write_hosted_fixture(d)
            (d / f"fintetherd-v{VER}-linux-x64.tar.gz").unlink()
            write_sha256sums(d)
            argv = [
                "create-draft-release.py",
                "--version",
                VER,
                "--sha",
                SHA_A,
                "--repo",
                "o/r",
                "--assets-dir",
                str(d),
                "--dry-run",
            ]
            with mock.patch.object(sys, "argv", argv):
                self.assertEqual(mod.main(), 1)

    def test_extra_asset_rejected(self):
        mod = load_script("create-draft-release")
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            write_hosted_fixture(d)
            (d / "bonus.zip").write_bytes(b"nope")
            write_sha256sums(d)
            argv = [
                "create-draft-release.py",
                "--version",
                VER,
                "--sha",
                SHA_A,
                "--repo",
                "o/r",
                "--assets-dir",
                str(d),
                "--dry-run",
            ]
            with mock.patch.object(sys, "argv", argv):
                self.assertEqual(mod.main(), 1)

    def test_metadata_sha_mismatch_rejected(self):
        mod = load_script("create-draft-release")
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            write_hosted_fixture(d, sha=SHA_B)
            argv = [
                "create-draft-release.py",
                "--version",
                VER,
                "--sha",
                SHA_A,
                "--repo",
                "o/r",
                "--assets-dir",
                str(d),
                "--dry-run",
            ]
            with mock.patch.object(sys, "argv", argv):
                self.assertEqual(mod.main(), 1)

    def test_checksum_mismatch_rejected(self):
        mod = load_script("create-draft-release")
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            write_hosted_fixture(d)
            (d / f"fintether-gateway-v{VER}-linux-amd64.docker.tar").write_bytes(b"corrupted")
            argv = [
                "create-draft-release.py",
                "--version",
                VER,
                "--sha",
                SHA_A,
                "--repo",
                "o/r",
                "--assets-dir",
                str(d),
                "--dry-run",
            ]
            with mock.patch.object(sys, "argv", argv):
                self.assertEqual(mod.main(), 1)

    def test_dry_run_ok(self):
        mod = load_script("create-draft-release")
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            write_hosted_fixture(d)
            argv = [
                "create-draft-release.py",
                "--version",
                VER,
                "--sha",
                SHA_A,
                "--repo",
                "o/r",
                "--assets-dir",
                str(d),
                "--dry-run",
            ]
            with mock.patch.object(sys, "argv", argv):
                self.assertEqual(mod.main(), 0)



class Sha256sumsAttachHelpersTests(unittest.TestCase):
    def test_lists_exactly_hosted_payloads(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            write_hosted_fixture(d)
            text = (d / "SHA256SUMS").read_text(encoding="utf-8")
            got = assert_sha256sums_lists_exactly(text, hosted_payload_asset_names(VER))
            self.assertEqual(set(got), set(hosted_payload_asset_names(VER)))
            for name, digest in got.items():
                self.assertRegex(digest, r"^[0-9a-f]{64}$")

    def test_rejects_short_digest(self):
        text = "deadbeef  release-metadata.json\n"
        with self.assertRaises(ValueError) as ctx:
            assert_sha256sums_lists_exactly(text, ["release-metadata.json"])
        self.assertIn("64 hex", str(ctx.exception))

    def test_rejects_missing_and_extra_payload_names(self):
        lines = [
            "a" * 64 + "  fintether-gateway-v0.1.0-linux-amd64.docker.tar",
            "b" * 64 + "  bonus.zip",
        ]
        with self.assertRaises(ValueError) as ctx:
            assert_sha256sums_lists_exactly("\n".join(lines) + "\n", hosted_payload_asset_names(VER))
        msg = str(ctx.exception)
        self.assertIn("missing", msg)
        self.assertIn("unexpected bonus.zip", msg)

    def test_preserving_keeps_hosted_lines_and_adds_mac(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            write_linux_hosted_fixture(d)
            original = (d / "SHA256SUMS").read_text(encoding="utf-8")
            mac = d / f"fintetherd-v{VER}-macos-arm64.tar.gz"
            mac.write_bytes(b"mac-bytes")
            rewritten = sha256sums_preserving_existing(original, mac)
            # Hosted lines must appear unchanged, in the same order, before the new Mac line.
            self.assertTrue(rewritten.startswith(original if original.endswith("\n") else original + "\n") or
                            all(line in rewritten.splitlines() for line in original.splitlines() if line.strip()))
            for line in original.splitlines():
                if line.strip():
                    self.assertIn(line, rewritten.splitlines())
            mac_line = [ln for ln in rewritten.splitlines() if ln.endswith(mac.name)]
            self.assertEqual(len(mac_line), 1)
            staging = d / "stage"
            staging.mkdir()
            (staging / mac.name).write_bytes(b"mac-bytes")
            (staging / "SHA256SUMS").write_text(rewritten, encoding="utf-8")
            verify_sha256sums_present_files(staging)
            # Listed hosted files are absent and must not be required.
            self.assertFalse((staging / "release-metadata.json").exists())

    def test_preserving_replaces_existing_mac_line_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            write_linux_hosted_fixture(d)
            original = (d / "SHA256SUMS").read_text(encoding="utf-8")
            mac_name = f"fintetherd-v{VER}-macos-arm64.tar.gz"
            stale = original + ("c" * 64) + f"  {mac_name}\n"
            mac = d / mac_name
            mac.write_bytes(b"fresh")
            rewritten = sha256sums_preserving_existing(stale, mac)
            self.assertNotIn("c" * 64, rewritten)
            hosted_lines = [ln for ln in original.splitlines() if ln.strip()]
            rewritten_lines = [ln for ln in rewritten.splitlines() if ln.strip()]
            self.assertEqual(rewritten_lines[:-1], hosted_lines)

    def test_download_named_asset_only(self):
        release = {
            "assets": [
                {"id": 11, "name": "SHA256SUMS"},
                {"id": 12, "name": "fintether-gateway-v0.1.0-linux-x64.tar.gz"},
            ]
        }
        run, calls = make_paginated_releases_runner(
            {1: []},
            asset_payloads={11: b"sums-only", 12: b"should-not-download"},
        )
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "SHA256SUMS"
            download_named_release_asset(release, REPO, "SHA256SUMS", dest, run=run)
            self.assertEqual(dest.read_bytes(), b"sums-only")
        self.assertTrue(any("releases/assets/11" in " ".join(c) for c in calls))
        self.assertFalse(any("releases/assets/12" in " ".join(c) for c in calls))


class AttachMacosTests(unittest.TestCase):
    def test_rejects_published_release(self):
        mod = load_script("attach-macos-draft-release")
        with tempfile.TemporaryDirectory() as tmp:
            mac = Path(tmp) / f"fintetherd-v{VER}-macos-arm64.tar.gz"
            mac.write_bytes(b"x")
            release = {
                "id": 9,
                "tag_name": "v0.1.0",
                "draft": False,
                "target_commitish": SHA_A,
                "assets": [],
            }
            with mock.patch.object(mod, "fetch_draft_release", lambda *a, **k: release):
                argv = [
                    "x",
                    "--version",
                    VER,
                    "--sha",
                    SHA_A,
                    "--repo",
                    "o/r",
                    "--mac-archive",
                    str(mac),
                ]
                with mock.patch.object(sys, "argv", argv):
                    self.assertEqual(
                        mod.main(platform_check=lambda: None, git_check=lambda _s: None),
                        1,
                    )

    def test_wrong_archive_name(self):
        mod = load_script("attach-macos-draft-release")
        with tempfile.TemporaryDirectory() as tmp:
            mac = Path(tmp) / "wrong-name.tar.gz"
            mac.write_bytes(b"x")
            argv = [
                "x",
                "--version",
                VER,
                "--sha",
                SHA_A,
                "--repo",
                "o/r",
                "--mac-archive",
                str(mac),
            ]
            with mock.patch.object(sys, "argv", argv):
                self.assertEqual(
                    mod.main(platform_check=lambda: None, git_check=lambda _s: None),
                    1,
                )

    def test_cli_has_no_skip_git_checks(self):
        mod = load_script("attach-macos-draft-release")
        parser = argparse.ArgumentParser()
        # Rebuild flags as in main by inspecting source
        src = (SCRIPTS / "attach-macos-draft-release.py").read_text(encoding="utf-8")
        self.assertNotIn("--skip-git-checks", src)
        self.assertIn("--dry-run", src)

    def test_script_does_not_call_full_asset_download_or_partial_rehash(self):
        src = (SCRIPTS / "attach-macos-draft-release.py").read_text(encoding="utf-8")
        self.assertNotIn("download_release_assets", src)
        self.assertNotIn("write_sha256sums(", src)
        self.assertNotIn("verify_sha256sums(", src)
        self.assertIn("download_named_release_asset", src)
        self.assertIn("sha256sums_preserving_existing", src)
        self.assertIn("verify_sha256sums_present_files", src)

    def test_dry_run_flag_accepted(self):
        mod = load_script("attach-macos-draft-release")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mac = root / f"fintetherd-v{VER}-macos-arm64.tar.gz"
            mac.write_bytes(b"mac")
            hosted = root / "hosted"
            hosted.mkdir()
            release, sums_id, sums_bytes = hosted_release_fixture(hosted, release_id=463564640)
            calls: list = []
            with mock.patch.object(mod, "fetch_draft_release", lambda *a, **k: release), mock.patch.object(
                mod, "run_gh", run_gh_sums_only(sums_id, sums_bytes, calls)
            ):
                argv = [
                    "x",
                    "--version",
                    VER,
                    "--sha",
                    SHA_A,
                    "--repo",
                    "o/r",
                    "--mac-archive",
                    str(mac),
                    "--dry-run",
                ]
                import io
                buf = io.StringIO()
                with mock.patch.object(sys, "argv", argv), mock.patch("sys.stdout", buf):
                    self.assertEqual(
                        mod.main(platform_check=lambda: None, git_check=lambda _s: None),
                        0,
                    )
                payload = json.loads(buf.getvalue())
                self.assertTrue(payload["dry_run"])
                plan = payload["would_do"]
                self.assertEqual(plan["release_id"], 463564640)
                self.assertEqual(plan["downloaded_assets"], ["SHA256SUMS"])
                self.assertEqual(set(plan["staging_files"]), {mac.name, "SHA256SUMS"})
                self.assertNotIn(f"fintether-gateway-v{VER}-linux-arm64.docker.tar", plan["staging_files"])
                self.assertEqual(set(plan["verified_hosted_asset_names"]), set(expected_hosted_asset_names(VER)))
                self.assertEqual(set(plan["preserved_hosted_sha256_lines"]), set(hosted_payload_asset_names(VER)))
                downloaded = [c for c in calls if any("releases/assets/" in x for x in c)]
                self.assertEqual(len(downloaded), 1)
                self.assertTrue(any(f"releases/assets/{sums_id}" in " ".join(c) for c in downloaded))

    def test_rejects_malformed_hosted_sha256sums(self):
        """Does not mock away the sums-only path: bad digest must fail without downloading payloads."""
        mod = load_script("attach-macos-draft-release")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mac = root / f"fintetherd-v{VER}-macos-arm64.tar.gz"
            mac.write_bytes(b"mac")
            hosted = root / "hosted"
            hosted.mkdir()
            release, sums_id, _ = hosted_release_fixture(hosted)
            bad = "deadbeef  release-metadata.json\n"
            calls: list = []
            with mock.patch.object(mod, "fetch_draft_release", lambda *a, **k: release), mock.patch.object(
                mod, "run_gh", run_gh_sums_only(sums_id, bad.encode(), calls)
            ):
                argv = [
                    "x",
                    "--version",
                    VER,
                    "--sha",
                    SHA_A,
                    "--repo",
                    "o/r",
                    "--mac-archive",
                    str(mac),
                ]
                with mock.patch.object(sys, "argv", argv):
                    self.assertEqual(
                        mod.main(platform_check=lambda: None, git_check=lambda _s: None),
                        1,
                    )
            self.assertTrue(any(f"releases/assets/{sums_id}" in " ".join(c) for c in calls))

    def test_rejects_sha256sums_missing_hosted_payload(self):
        mod = load_script("attach-macos-draft-release")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mac = root / f"fintetherd-v{VER}-macos-arm64.tar.gz"
            mac.write_bytes(b"mac")
            hosted = root / "hosted"
            hosted.mkdir()
            release, sums_id, sums_bytes = hosted_release_fixture(hosted)
            lines = [ln for ln in sums_bytes.decode().splitlines() if "release-metadata.json" not in ln]
            truncated = ("\n".join(lines) + "\n").encode()
            with mock.patch.object(mod, "fetch_draft_release", lambda *a, **k: release), mock.patch.object(
                mod, "run_gh", run_gh_sums_only(sums_id, truncated, [])
            ):
                argv = [
                    "x",
                    "--version",
                    VER,
                    "--sha",
                    SHA_A,
                    "--repo",
                    "o/r",
                    "--mac-archive",
                    str(mac),
                ]
                with mock.patch.object(sys, "argv", argv):
                    self.assertEqual(
                        mod.main(platform_check=lambda: None, git_check=lambda _s: None),
                        1,
                    )

    def test_rejects_draft_missing_hosted_asset_name(self):
        mod = load_script("attach-macos-draft-release")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mac = root / f"fintetherd-v{VER}-macos-arm64.tar.gz"
            mac.write_bytes(b"mac")
            hosted = root / "hosted"
            hosted.mkdir()
            release, sums_id, sums_bytes = hosted_release_fixture(hosted)
            release["assets"] = [a for a in release["assets"] if a["name"] != f"fintether-gateway-v{VER}-linux-arm64.docker.tar"]
            with mock.patch.object(mod, "fetch_draft_release", lambda *a, **k: release), mock.patch.object(
                mod, "run_gh", run_gh_sums_only(sums_id, sums_bytes, [])
            ):
                argv = [
                    "x",
                    "--version",
                    VER,
                    "--sha",
                    SHA_A,
                    "--repo",
                    "o/r",
                    "--mac-archive",
                    str(mac),
                ]
                with mock.patch.object(sys, "argv", argv):
                    self.assertEqual(
                        mod.main(platform_check=lambda: None, git_check=lambda _s: None),
                        1,
                    )

    def test_rejects_missing_hosted_sha256sums(self):
        mod = load_script("attach-macos-draft-release")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mac = root / f"fintetherd-v{VER}-macos-arm64.tar.gz"
            mac.write_bytes(b"mac")
            hosted = root / "hosted"
            hosted.mkdir()
            release, _sums_id, sums_bytes = hosted_release_fixture(hosted)
            release["assets"] = [a for a in release["assets"] if a["name"] != "SHA256SUMS"]
            with mock.patch.object(mod, "fetch_draft_release", lambda *a, **k: release), mock.patch.object(
                mod, "run_gh", run_gh_sums_only(0, sums_bytes, [])
            ):
                argv = [
                    "x",
                    "--version",
                    VER,
                    "--sha",
                    SHA_A,
                    "--repo",
                    "o/r",
                    "--mac-archive",
                    str(mac),
                ]
                with mock.patch.object(sys, "argv", argv):
                    self.assertEqual(
                        mod.main(platform_check=lambda: None, git_check=lambda _s: None),
                        1,
                    )

    def test_upload_rewrites_sums_without_redownloading_payloads(self):
        mod = load_script("attach-macos-draft-release")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mac = root / f"fintetherd-v{VER}-macos-arm64.tar.gz"
            mac.write_bytes(b"mac")
            hosted = root / "hosted"
            hosted.mkdir()
            release, sums_id, sums_bytes = hosted_release_fixture(
                hosted, release_id=463564640, linux_only=True
            )
            original_lines = [ln for ln in sums_bytes.decode().splitlines() if ln.strip()]
            calls: list = []
            uploaded: list = []

            def run(args, input_bytes=None):
                calls.append(list(args))
                path = args[-1] if args else ""
                if f"releases/assets/{sums_id}" in path and not (args and args[0] == "--method" and args[1] == "DELETE"):
                    return sums_bytes
                if "/releases/assets/" in path and args[:2] != ["--method", "DELETE"]:
                    raise AssertionError(f"must not download non-sums asset: {args!r}")
                if args[:2] == ["--method", "DELETE"]:
                    return b""
                if args[:2] == ["--method", "POST"]:
                    # --input <path> is in args
                    src = None
                    if "--input" in args:
                        src = Path(args[args.index("--input") + 1])
                    uploaded.append(src.name if src is not None else path)
                    if src is not None and src.name == "SHA256SUMS":
                        uploaded.append(("SHA256SUMS_BODY", src.read_text(encoding="utf-8")))
                    return json.dumps({"ok": True}).encode()
                raise AssertionError(f"unexpected gh api call: {args!r}")

            with mock.patch.object(mod, "fetch_draft_release", lambda *a, **k: release), mock.patch.object(
                mod, "run_gh", run
            ):
                argv = [
                    "x",
                    "--version",
                    VER,
                    "--sha",
                    SHA_A,
                    "--repo",
                    "o/r",
                    "--mac-archive",
                    str(mac),
                    "--upload",
                ]
                import io
                buf = io.StringIO()
                with mock.patch.object(sys, "argv", argv), mock.patch("sys.stdout", buf):
                    self.assertEqual(
                        mod.main(platform_check=lambda: None, git_check=lambda _s: None),
                        0,
                    )
                payload = json.loads(buf.getvalue())
                self.assertEqual(payload["release_id"], 463564640)
                self.assertEqual(payload["uploaded"], [mac.name, "SHA256SUMS"])
            bodies = [item for item in uploaded if isinstance(item, tuple)]
            self.assertEqual(len(bodies), 1)
            body = bodies[0][1]
            for line in original_lines:
                self.assertIn(line, body.splitlines())
            mac_lines = [ln for ln in body.splitlines() if ln.endswith(mac.name)]
            self.assertEqual(len(mac_lines), 1)


class FinalizeTests(unittest.TestCase):
    def test_missing_mac_asset(self):
        mod = load_script("finalize-draft-release")
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            write_hosted_fixture(d)
            (d / f"fintetherd-v{VER}-macos-arm64.tar.gz").unlink()
            write_sha256sums(d)
            with self.assertRaises(ValueError):
                mod.validate_assets(d, VER, SHA_A)

    def test_wrong_metadata_sha(self):
        mod = load_script("finalize-draft-release")
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            write_complete_fixture(d, sha=SHA_B)
            with self.assertRaises(ValueError) as ctx:
                mod.validate_assets(d, VER, SHA_A)
            self.assertIn("source_commit_sha", str(ctx.exception))

    def test_complete_ok(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            write_complete_fixture(d)
            names = validate_complete_assets_dir(d, version=VER, sha=SHA_A)
            self.assertIn("SHA256SUMS", names)


class PromoteScriptTests(unittest.TestCase):
    def test_rejects_latest_version(self):
        rc = subprocess.run(
            ["bash", str(SCRIPTS / "promote-release-container.sh"), "latest", "/nonexistent", "ghcr.io/o/i"],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(rc.returncode, 0)
        self.assertTrue("latest" in rc.stderr.lower() or "archive not found" in rc.stderr.lower() or rc.returncode != 0)
        # Ensure we fail on version before docker when archive exists
        with tempfile.NamedTemporaryFile() as tf:
            rc2 = subprocess.run(
                ["bash", str(SCRIPTS / "promote-release-container.sh"), "latest", tf.name, "ghcr.io/o/i"],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(rc2.returncode, 0)
            self.assertIn("latest", rc2.stderr.lower())


def _init_git_fixture(repo: Path) -> str:
    """Minimal repo with the same generated-output gitignore rules as the main tree."""
    subprocess.check_call(["git", "init", "-b", "main"], cwd=repo, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.check_call(["git", "config", "user.email", "release-test@example.com"], cwd=repo)
    subprocess.check_call(["git", "config", "user.name", "release-test"], cwd=repo)
    (repo / ".gitignore").write_text(
        "/dist/macos-attach/\n__pycache__/\n*.py[cod]\n",
        encoding="utf-8",
    )
    (repo / "Cargo.toml").write_text('[workspace.package]\nversion = "0.1.0"\n', encoding="utf-8")
    subprocess.check_call(["git", "add", ".gitignore", "Cargo.toml"], cwd=repo)
    subprocess.check_call(["git", "commit", "-m", "init"], cwd=repo)
    return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip().lower()


class GitCheckoutHygieneTests(unittest.TestCase):
    """assert_clean_checkout_sha must ignore gitignored generated output, not bypass real dirtiness."""

    def test_root_gitignore_covers_documented_generated_paths(self):
        text = (ROOT / ".gitignore").read_text(encoding="utf-8")
        self.assertIn("/dist/macos-attach/", text)
        self.assertIn("__pycache__/", text)

    def test_ignored_package_output_and_pycache_allowed(self):
        mod = load_script("attach-macos-draft-release")
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            sha = _init_git_fixture(repo)
            out = repo / "dist" / "macos-attach"
            out.mkdir(parents=True)
            (out / f"fintetherd-v{VER}-macos-arm64.tar.gz").write_bytes(b"mac-pkg")
            pyc = repo / "scripts" / "__pycache__"
            pyc.mkdir(parents=True)
            (pyc / "release_common.cpython-312.pyc").write_bytes(b"\x00")
            porcelain = subprocess.check_output(["git", "status", "--porcelain"], cwd=repo, text=True).strip()
            self.assertEqual(porcelain, "", msg=f"expected clean porcelain, got: {porcelain!r}")
            prev = os.getcwd()
            try:
                os.chdir(repo)
                mod.assert_clean_checkout_sha(sha)
            finally:
                os.chdir(prev)

    def test_tracked_modification_still_rejected(self):
        mod = load_script("attach-macos-draft-release")
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            sha = _init_git_fixture(repo)
            (repo / "Cargo.toml").write_text("# tampered\n", encoding="utf-8")
            prev = os.getcwd()
            try:
                os.chdir(repo)
                with self.assertRaises(ValueError) as ctx:
                    mod.assert_clean_checkout_sha(sha)
                self.assertIn("dirty", str(ctx.exception).lower())
            finally:
                os.chdir(prev)

    def test_unrelated_untracked_source_still_rejected(self):
        mod = load_script("attach-macos-draft-release")
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            sha = _init_git_fixture(repo)
            (repo / "notes-tmp.txt").write_text("scratch", encoding="utf-8")
            prev = os.getcwd()
            try:
                os.chdir(repo)
                with self.assertRaises(ValueError) as ctx:
                    mod.assert_clean_checkout_sha(sha)
                self.assertIn("dirty", str(ctx.exception).lower())
            finally:
                os.chdir(prev)

    def test_tracked_file_under_ignored_dir_still_rejected(self):
        """Force-added tracked content under an ignored directory remains a blocker."""
        mod = load_script("attach-macos-draft-release")
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            sha = _init_git_fixture(repo)
            marker = repo / "dist" / "macos-attach" / "TRACKED_MARKER"
            marker.parent.mkdir(parents=True)
            marker.write_text("keep", encoding="utf-8")
            subprocess.check_call(["git", "add", "-f", "dist/macos-attach/TRACKED_MARKER"], cwd=repo)
            subprocess.check_call(["git", "commit", "-m", "force-track marker"], cwd=repo)
            sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip().lower()
            marker.write_text("changed", encoding="utf-8")
            prev = os.getcwd()
            try:
                os.chdir(repo)
                with self.assertRaises(ValueError) as ctx:
                    mod.assert_clean_checkout_sha(sha)
                self.assertIn("dirty", str(ctx.exception).lower())
            finally:
                os.chdir(prev)


class DocsAndWiringTests(unittest.TestCase):
    def test_owner_doc_dry_run_parses(self):
        mod = load_script("attach-macos-draft-release")
        with tempfile.TemporaryDirectory() as tmp:
            mac = Path(tmp) / f"fintetherd-v{VER}-macos-arm64.tar.gz"
            mac.write_bytes(b"x")
            # Documented argv shape must be accepted by argparse (unknown flags would exit 2 via SystemExit)
            argv = [
                "attach-macos-draft-release.py",
                "--version",
                VER,
                "--sha",
                SHA_A,
                "--repo",
                "finogeeks/fintether",
                "--mac-archive",
                str(mac),
                "--dry-run",
            ]
            with mock.patch.object(sys, "argv", argv), mock.patch.object(
                mod, "fetch_draft_release", side_effect=RuntimeError("stop-after-parse")
            ):
                try:
                    mod.main(platform_check=lambda: None, git_check=lambda _s: None)
                except RuntimeError as exc:
                    self.assertEqual(str(exc), "stop-after-parse")

    def test_test_ci_local_runs_release_tests(self):
        text = (SCRIPTS / "test-ci-local.sh").read_text(encoding="utf-8")
        self.assertIn("scripts/tests/test_release_scripts.py", text)

    def test_hybrid_doc_mentions_local_entrypoint(self):
        text = (ROOT / "docs/releasing.md").read_text(encoding="utf-8")
        self.assertIn("test-ci-local.sh", text)
        self.assertIn("linux/amd64", text)
        self.assertIn("linux/arm64", text)
        self.assertIn("install-gateway.sh", text)

    def test_gateway_docker_entrypoint_harness(self):
        bash = SCRIPTS / "tests" / "test_gateway_docker_entrypoint.sh"
        self.assertTrue(bash.is_file())
        rc = subprocess.run(["bash", str(bash)], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(rc.returncode, 0, msg=rc.stdout + rc.stderr)


class WorkflowStaticTests(unittest.TestCase):
    def test_release_workflow_includes_cross_platform_daemon_jobs(self):
        text = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        self.assertIn("gateway-docker-amd64:", text)
        self.assertIn("ubuntu-24.04-arm", text)
        self.assertIn("macos-daemon-arm64:", text)
        self.assertIn("windows-daemon-x64:", text)
        self.assertIn("macos-latest", text)
        self.assertIn("windows-latest", text)
        self.assertNotIn("linux-server:", text)
        self.assertIn("workflow_dispatch:", text)
        self.assertNotIn("pull_request:", text)

    def test_release_workflow_pins_actions_and_toolchain(self):
        text = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        self.assertNotIn("@v4", text)
        self.assertNotIn("@stable", text)
        self.assertNotIn("Swatinem/rust-cache", text)
        self.assertIn("toolchain: 1.100.1", text)
        self.assertIn("RUSTUP_TOOLCHAIN: 1.100.1", text)
        self.assertIn("rustc --version", text)
        self.assertIn("targets: x86_64-unknown-linux-musl", text)
        self.assertIn("targets: aarch64-unknown-linux-musl", text)
        self.assertIn("CC_x86_64_unknown_linux_musl", text)
        self.assertIn("CC_aarch64_unknown_linux_musl", text)
        self.assertIn("x86_64-unknown-linux-musl/release/fintetherd", text)
        self.assertIn("aarch64-apple-darwin", text)
        self.assertIn("x86_64-pc-windows-msvc", text)
        self.assertIn("--bin fintether-gateway", text)
        self.assertIn("--bin fintether-cli", text)
        self.assertIn("-p fintether-cli", text)
        self.assertIn("release/fintether-cli", text)

    def test_production_dockerfile_container_mode_and_no_gen_test_tls(self):
        dockerfile = (ROOT / "packaging/gateway/Dockerfile").read_text(encoding="utf-8")
        self.assertNotIn("gen-test-tls", dockerfile)
        self.assertIn("FINTETHER_GATEWAY_IN_CONTAINER=1", dockerfile)
        self.assertIn("EXPOSE 8787 8788 8789 8790", dockerfile)

    def test_packaging_gateway_readme_loopback_publish_8790(self):
        text = (ROOT / "packaging/gateway/README.md").read_text(encoding="utf-8")
        self.assertIn("127.0.0.1:8790:8790", text)
        self.assertIn("127.0.0.1:8788:8788", text)

    def test_packaging_gateway_compose_loopback_publish_only(self):
        text = (ROOT / "packaging/gateway/docker-compose.yml").read_text(encoding="utf-8")
        self.assertIn("127.0.0.1:8790:8790", text)
        self.assertIn("127.0.0.1:8788:8788", text)
        self.assertNotRegex(text, r'-\s*"8790:8790"')
        self.assertNotRegex(text, r'-\s*"0\.0\.0\.0:8790')

    def test_packaging_gateway_entrypoint_chmods_data_dir(self):
        entrypoint = (ROOT / "packaging/gateway/docker-entrypoint.sh").read_text(encoding="utf-8")
        self.assertIn("chmod 700", entrypoint)
        self.assertIn('DATA_DIR="${FINTETHER_DATA_DIR:-/var/lib/fintether}"', entrypoint)

    def test_build_script_supports_both_linux_platforms(self):
        text = (SCRIPTS / "build-release-docker-image.sh").read_text(encoding="utf-8")
        self.assertIn("--platform", text)
        self.assertIn("linux/amd64", text)
        self.assertIn("linux/arm64", text)

    def test_package_release_linux_gateway_tarballs_include_gateway_and_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            gw = root / "fintether-gateway"
            cli = root / "fintether-cli"
            gw.write_bytes(b"gw")
            cli.write_bytes(b"cli")
            dest = root / "out"
            dest.mkdir()
            for kind in ("linux-gateway-x64", "linux-gateway-arm64"):
                rc = subprocess.run(
                    [
                        "bash",
                        str(SCRIPTS / "package-release.sh"),
                        VER,
                        kind,
                        str(dest),
                        str(gw),
                        str(cli),
                    ],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(rc.returncode, 0, msg=rc.stderr)
            arm = dest / f"fintether-gateway-v{VER}-linux-arm64.tar.gz"
            x64 = dest / f"fintether-gateway-v{VER}-linux-x64.tar.gz"
            self.assertTrue(arm.is_file())
            self.assertTrue(x64.is_file())
            for archive, suffix in ((x64, "linux-x64"), (arm, "linux-arm64")):
                prefix = f"fintether-gateway-v{VER}-{suffix}/"
                with tarfile.open(archive, "r:gz") as tf:
                    names = {m.name for m in tf.getmembers()}
                    self.assertIn(f"{prefix}fintether-gateway", names)
                    self.assertIn(f"{prefix}fintether-cli", names)
                    self.assertIn(f"{prefix}README.md", names)
                    readme = tf.extractfile(f"{prefix}README.md")
                    self.assertIsNotNone(readme)
                    body = readme.read().decode("utf-8")
                self.assertIn("fintether-cli", body)
                self.assertIn("audit-verify", body)

    def test_release_rustflags_prepends_remap_prefixes(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = os.environ.copy()
            env["HOME"] = tmp
            env["CARGO_HOME"] = str(Path(tmp) / ".cargo")
            env["RUSTFLAGS"] = "-C debuginfo=0"
            Path(env["CARGO_HOME"]).mkdir()
            rc = subprocess.run(
                ["bash", "-c", "source scripts/release-rustflags.sh && printf '%s\\n' \"$RUSTFLAGS\""],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(rc.returncode, 0, msg=rc.stderr)
            flags = rc.stdout.strip()
            self.assertIn("-C debuginfo=0", flags)
            self.assertRegex(flags, r"--remap-path-prefix=.+=/home/")
            self.assertIn("--remap-path-prefix=", flags)
            self.assertIn("=/build/", flags)
            self.assertIn("=/cargo/", flags)

    def test_check_release_artifact_accepts_clean_tarball(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stage = root / "bundle"
            stage.mkdir()
            (stage / "fintetherd").write_bytes(b"clean\x00/build/src/lib.rs\x00")
            (stage / "fintetherd").chmod(0o755)
            archive = root / "clean.tar.gz"
            subprocess.run(
                [
                    "bash",
                    str(SCRIPTS / "package-release.sh"),
                    VER,
                    "linux-daemon",
                    str(root),
                    str(stage / "fintetherd"),
                ],
                cwd=ROOT,
                check=True,
                capture_output=True,
                text=True,
            )
            found = list(root.glob("fintetherd-v*.tar.gz"))
            self.assertEqual(len(found), 1)
            rc = subprocess.run(
                ["bash", str(SCRIPTS / "check-release-artifact.sh"), str(found[0])],
                cwd=ROOT,
                capture_output=True,
                text=True,
                env={**os.environ, "HOME": "/home/positivedoesnotappear", "USER": "noop"},
            )
            self.assertEqual(rc.returncode, 0, msg=rc.stdout + rc.stderr)

    def test_windows_release_includes_install_ps1(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_exe = root / "fintetherd.exe"
            fake_exe.write_bytes(b"MZ\x90fake")
            subprocess.run(
                [
                    "bash",
                    str(SCRIPTS / "package-release.sh"),
                    VER,
                    "windows-daemon",
                    str(root),
                    str(fake_exe),
                ],
                cwd=ROOT,
                check=True,
                capture_output=True,
                text=True,
            )
            archive = root / f"fintetherd-v{VER}-windows-x64.zip"
            self.assertTrue(archive.is_file())
            with zipfile.ZipFile(archive) as zf:
                names = zf.namelist()
            base = f"fintetherd-v{VER}-windows-x64/"
            self.assertIn(f"{base}install.ps1", names)
            self.assertIn(f"{base}uninstall.ps1", names)
            self.assertIn(f"{base}fintetherd.exe", names)

    def test_check_release_artifact_rejects_home_path_in_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stage = root / "bundle"
            stage.mkdir()
            leak = b"needle /home/badbuilder/project/foo.rs and tail\x00"
            (stage / "fintetherd").write_bytes(leak)
            (stage / "fintetherd").chmod(0o755)
            bundle_name = f"fintetherd-v{VER}-linux-x64"
            subprocess.run(
                ["tar", "-C", str(root), "-czf", str(root / "bad.tar.gz"), "bundle"],
                check=True,
            )
            bad_bin = root / "badbin"
            bad_bin.write_bytes(leak)
            bad_bin.chmod(0o755)
            # Tar with non-root ownership when GNU tar is available.
            if (
                subprocess.run(["tar", "--version"], capture_output=True, text=True).stdout
                and "GNU" in subprocess.run(["tar", "--version"], capture_output=True, text=True).stdout
            ):
                staging = root / bundle_name
                staging.mkdir()
                (staging / "fintetherd").write_bytes(leak)
                (staging / "fintetherd").chmod(0o755)
                subprocess.run(
                    [
                        "tar",
                        "-C",
                        str(root),
                        "-czf",
                        str(root / "leak.tar.gz"),
                        "--owner=65534",
                        "--group=65534",
                        "--numeric-owner",
                        bundle_name,
                    ],
                    check=True,
                )
                rc = subprocess.run(
                    ["bash", str(SCRIPTS / "check-release-artifact.sh"), str(root / "leak.tar.gz")],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(rc.returncode, 0)
            rc = subprocess.run(
                ["bash", str(SCRIPTS / "check-release-artifact.sh"), "--stage", str(stage)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                env={**os.environ, "HOME": "/home/ignored", "USER": "ignored"},
            )
            self.assertNotEqual(rc.returncode, 0, msg=rc.stdout + rc.stderr)
            self.assertIn("VIOLATION", rc.stderr + rc.stdout)

    def test_collect_hybrid_release_assets_copies_gateway_bootstrap(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            art = root / "artifacts"
            art.mkdir()
            out = root / "out"
            ver = VER
            sha = SHA_A
            for name in (
                f"fintether-gateway-v{ver}-linux-amd64.docker.tar",
                f"fintether-gateway-v{ver}-linux-arm64.docker.tar",
                f"fintether-gateway-v{ver}-linux-x64.tar.gz",
                f"fintether-gateway-v{ver}-linux-arm64.tar.gz",
                f"fintetherd-v{ver}-linux-x64.tar.gz",
                f"fintetherd-v{ver}-macos-arm64.tar.gz",
                f"fintetherd-v{ver}-windows-x64.zip",
            ):
                (art / name).write_bytes(b"fixture")
            rc = subprocess.run(
                [
                    "bash",
                    str(SCRIPTS / "collect-hybrid-release-assets.sh"),
                    ver,
                    sha,
                    str(out),
                    str(art),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
            )
            self.assertEqual(rc.returncode, 0, msg=rc.stdout + rc.stderr)
            gateway = out / "install-gateway.sh"
            self.assertTrue(gateway.is_file(), "install-gateway.sh must be copied from repo root")
            sums = (out / "SHA256SUMS").read_text(encoding="utf-8")
            self.assertIn("install-gateway.sh", sums)
            verify_sha256sums(out)
            validate_hosted_assets_dir(out, version=ver, sha=sha)

    def test_release_workflow_sources_rustflags(self):
        text = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        self.assertGreaterEqual(text.count("source scripts/release-rustflags.sh"), 3)

    def test_shellcheck_release_scripts_if_available(self):
        if subprocess.run(["which", "shellcheck"], capture_output=True).returncode != 0:
            self.skipTest("shellcheck not installed")
        scripts = [
            SCRIPTS / "build-release-docker-image.sh",
            SCRIPTS / "check-release-artifact.sh",
            SCRIPTS / "collect-hybrid-release-assets.sh",
            SCRIPTS / "package-release.sh",
            SCRIPTS / "promote-release-container.sh",
            SCRIPTS / "release-rustflags.sh",
            SCRIPTS / "install-lib.sh",
            ROOT / "packaging/gateway/docker-entrypoint.sh",
            ROOT / "install.sh",
            ROOT / "install-gateway.sh",
            ROOT / "packaging/device/macos/install.sh",
            SCRIPTS / "tests/test_install_scripts.sh",
        ]
        rc = subprocess.run(["shellcheck", "-x", *[str(s) for s in scripts]]).returncode
        self.assertEqual(rc, 0)

    @unittest.skipUnless(sys.platform.startswith("linux"), "install harness exercises Linux install.sh paths")
    def test_install_scripts_offline_harness(self):
        bash = SCRIPTS / "tests" / "test_install_scripts.sh"
        self.assertTrue(bash.is_file())
        rc = subprocess.run(["bash", str(bash)], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(rc.returncode, 0, msg=rc.stdout + rc.stderr)

    def test_writable_install_dir_zero_padded_stat_mode(self):
        if subprocess.run(["which", "sh"], capture_output=True).returncode != 0:
            self.skipTest("sh not available")
        lib = SCRIPTS / "install-lib.sh"
        with tempfile.TemporaryDirectory() as td:
            bindir = Path(td) / "bin"
            bindir.mkdir()
            stub = bindir / "stat"
            stub.write_text(
                "#!/bin/sh\n"
                "if [ \"$1\" = \"-c\" ] && [ \"$2\" = '%a' ]; then\n"
                "  printf '%s\\n' \"${FINTETHER_TEST_STAT_MODE:?}\"\n"
                "  exit 0\n"
                "fi\n"
                "exec /usr/bin/stat \"$@\"\n",
                encoding="utf-8",
            )
            stub.chmod(0o755)
            inst = Path(td) / "inst"
            inst.mkdir()
            for mode, expect_reject in (("0757", True), ("0755", False)):
                env = {**os.environ, "PATH": f"{bindir}:{os.environ['PATH']}", "FINTETHER_TEST_STAT_MODE": mode}
                rc = subprocess.run(
                    ["sh", "-c", f'. "{lib}"; fintether_reject_writable_install_dir "{inst}"'],
                    env=env,
                    capture_output=True,
                    text=True,
                    cwd=ROOT,
                )
                if expect_reject:
                    self.assertNotEqual(rc.returncode, 0, msg=f"mode {mode}: {rc.stdout}{rc.stderr}")
                    self.assertIn("world-writable", rc.stderr + rc.stdout)
                else:
                    self.assertEqual(rc.returncode, 0, msg=f"mode {mode}: {rc.stdout}{rc.stderr}")

    def test_install_lib_inlined_identically(self):
        marker = "# FINTETHER_INSTALL_LIB_INLINE\n"
        lib_text = (SCRIPTS / "install-lib.sh").read_text(encoding="utf-8")
        self.assertIn(marker, lib_text)
        canonical = lib_text.split(marker, 1)[1]
        for name in ("install.sh", "install-gateway.sh"):
            body = (ROOT / name).read_text(encoding="utf-8")
            inlined = body.split(marker, 1)[1].split("\nusage()", 1)[0]
            self.assertEqual(inlined, canonical, msg=f"{name} lib block drift")

    def test_macos_uninstall_matches_install_sh(self):
        uninstall = ROOT / "packaging/device/macos/uninstall.sh"
        inst = (ROOT / "install.sh").read_text(encoding="utf-8")
        expected = uninstall.read_text(encoding="utf-8")
        import re

        m = re.search(
            r"cat > \"\$UNINSTALL_DEST\" <<'UNINSTALL'\n(.*?)UNINSTALL\n[ \t]*chmod 0755 \"\$UNINSTALL_DEST\"",
            inst,
            re.DOTALL,
        )
        self.assertIsNotNone(m, "install.sh missing uninstall heredoc or chmod line")
        self.assertEqual(m.group(1), expected)


class MirrorGatewayImageLibTests(unittest.TestCase):
    def test_manifest_list_platforms(self):
        from mirror_gateway_image_lib import (
            assert_manifest_list_platforms,
            manifest_list_platforms,
        )

        sample = {
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [
                {"platform": {"os": "linux", "architecture": "amd64"}, "digest": "sha256:" + "a" * 64},
                {"platform": {"os": "linux", "architecture": "arm64"}, "digest": "sha256:" + "b" * 64},
            ],
        }
        plats = manifest_list_platforms(sample)
        assert_manifest_list_platforms(plats)
        self.assertEqual(plats, frozenset({"linux/amd64", "linux/arm64"}))

    def test_assert_release_published_rejects_draft(self):
        from mirror_gateway_image_lib import assert_release_published

        with self.assertRaises(ValueError) as ctx:
            assert_release_published({"draft": True, "tag_name": f"v{VER}"}, version=VER)
        self.assertIn("draft", str(ctx.exception).lower())

    def test_assert_ghcr_source_manifest_rejects_extra_platform(self):
        from mirror_gateway_image_lib import assert_ghcr_source_manifest

        sample = {
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [
                {"platform": {"os": "linux", "architecture": "amd64"}},
                {"platform": {"os": "linux", "architecture": "arm64"}},
                {"platform": {"os": "linux", "architecture": "386"}},
            ],
        }
        with self.assertRaises(ValueError):
            assert_ghcr_source_manifest(json.dumps(sample))

    def test_mirror_job_summary_includes_data_rows(self):
        from mirror_gateway_image_lib import append_mirror_job_summary, mirror_summary_table

        rows = [
            "| GHCR (source) | `ghcr.io/org/i:0.1.0` | `sha256:aa` | linux/amd64 linux/arm64 | ok |",
            "| Docker Hub | — | — | — | skipped (no creds) |",
        ]
        md = append_mirror_job_summary(
            version=VER,
            ghcr_ref="ghcr.io/org/i:0.1.0",
            src_digest="sha256:aa",
            table_body_rows=rows,
            summary_path=None,
        )
        table = mirror_summary_table(rows)
        self.assertIn("Docker Hub", table)
        self.assertIn("GHCR (source)", table)
        self.assertIn(table, md)

    def test_registry_skip_reasons(self):
        from mirror_gateway_image_lib import registry_skip_reason_acr, registry_skip_reason_dockerhub

        self.assertIsNone(registry_skip_reason_dockerhub("ns", "user", "token", enabled=True))
        self.assertIn("DOCKERHUB_NAMESPACE", registry_skip_reason_dockerhub("", "user", "token", enabled=True))
        self.assertIn("DOCKERHUB_TOKEN", registry_skip_reason_dockerhub("ns", "user", "", enabled=True))
        self.assertIn("disabled", registry_skip_reason_dockerhub("ns", "", "", enabled=False))
        self.assertIsNone(
            registry_skip_reason_acr("reg.example", "ns", "u", "p", enabled=True),
        )
        self.assertIn("ACR_REGISTRY", registry_skip_reason_acr("", "ns", "u", "p", enabled=True))

    def test_ghcr_and_mirror_refs(self):
        from mirror_gateway_image_lib import acr_image_ref, dockerhub_image_ref, ghcr_image_ref

        self.assertEqual(ghcr_image_ref("Geeksfino", VER), f"ghcr.io/geeksfino/fintether-gateway:{VER}")
        self.assertEqual(dockerhub_image_ref("myorg", VER), f"docker.io/myorg/fintether-gateway:{VER}")
        self.assertEqual(
            acr_image_ref("registry.cn-hangzhou.aliyuncs.com", "geeksfino", VER),
            f"registry.cn-hangzhou.aliyuncs.com/geeksfino/fintether-gateway:{VER}",
        )

if __name__ == "__main__":
    unittest.main()
