"""Shared helpers for hybrid release preparation (offline-testable)."""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
from pathlib import Path
from typing import Any, Callable

SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$", re.I)

RELEASE_ARCHIVE_SUFFIXES = (".tar.gz", ".zip", ".docker.tar")


def normalize_version(version: str) -> str:
    if not version or version.startswith("v"):
        raise ValueError("version must look like 0.1.0 with no leading v")
    if version.lower() == "latest":
        raise ValueError("version must not be 'latest' (refusing mutable tags)")
    if not SEMVER_RE.match(version):
        raise ValueError(f"invalid semver: {version!r}")
    return version


def normalize_sha(sha: str) -> str:
    sha = sha.strip().lower()
    if not SHA_RE.match(sha):
        raise ValueError(f"commit sha must be 40 hex chars (got {sha!r})")
    return sha


def tag_for_version(version: str) -> str:
    return f"v{normalize_version(version)}"


def expected_hosted_asset_names(version: str) -> list[str]:
    ver = normalize_version(version)
    return [
        f"fintether-gateway-v{ver}-linux-amd64.docker.tar",
        f"fintether-gateway-v{ver}-linux-arm64.docker.tar",
        f"fintether-gateway-v{ver}-linux-x64.tar.gz",
        f"fintether-gateway-v{ver}-linux-arm64.tar.gz",
        f"fintetherd-v{ver}-linux-x64.tar.gz",
        f"fintetherd-v{ver}-macos-arm64.tar.gz",
        f"fintetherd-v{ver}-windows-x64.zip",
        "install-gateway.sh",
        "install-windows.ps1",
        "install-fintetherd.cmd",
        "release-metadata.json",
        "SHA256SUMS",
    ]


def expected_complete_asset_names(version: str) -> list[str]:
    """Full draft/publish asset set (CI-hosted; same as hosted since v0.1+)."""
    return expected_hosted_asset_names(version)


def is_release_payload_file(name: str) -> bool:
    if name == "SHA256SUMS" or name == "release-metadata.json":
        return True
    if name in ("install-gateway.sh", "install-windows.ps1", "install-fintetherd.cmd"):
        return True
    return any(name.endswith(s) for s in RELEASE_ARCHIVE_SUFFIXES)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def write_sha256sums(directory: Path, out_path: Path | None = None) -> Path:
    """Write GNU-style SHA256SUMS for release payload files in directory."""
    directory = directory.resolve()
    out_path = out_path or (directory / "SHA256SUMS")
    files = sorted(
        p for p in directory.iterdir() if p.is_file() and is_release_payload_file(p.name) and p.name != "SHA256SUMS"
    )
    lines: list[str] = []
    for path in files:
        digest = sha256_file(path)
        lines.append(f"{digest}  {path.name}")
    out_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return out_path


def verify_sha256sums(directory: Path, sums_path: Path | None = None) -> None:
    sums_path = sums_path or (directory / "SHA256SUMS")
    if not sums_path.is_file():
        raise ValueError(f"missing {sums_path}")
    listed: set[str] = set()
    for line in sums_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise ValueError(f"malformed SHA256SUMS line: {line!r}")
        digest, name = parts[0], parts[1].lstrip()
        if name.startswith("*"):
            name = name[1:]
        path = directory / name
        if not path.is_file():
            raise ValueError(f"SHA256SUMS lists missing file: {name}")
        if sha256_file(path) != digest.lower():
            raise ValueError(f"checksum mismatch for {name}")
        listed.add(name)
    payload = {
        p.name
        for p in directory.iterdir()
        if p.is_file() and is_release_payload_file(p.name) and p.name != "SHA256SUMS"
    }
    unlisted = sorted(payload - listed)
    if unlisted:
        raise ValueError(f"files present but missing from SHA256SUMS: {', '.join(unlisted)}")


SHA256_DIGEST_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def hosted_payload_asset_names(version: str) -> list[str]:
    """Hosted payload files that belong in SHA256SUMS (every hosted asset except SHA256SUMS)."""
    return [n for n in expected_hosted_asset_names(version) if n != "SHA256SUMS"]


def _deferred_device_and_windows_bootstrap_names(version: str) -> tuple[str, ...]:
    """Assets added after Linux/docker jobs (macOS attach, Windows zip, or collect)."""
    ver = normalize_version(version)
    return (
        f"fintetherd-v{ver}-macos-arm64.tar.gz",
        f"fintetherd-v{ver}-windows-x64.zip",
        "install-gateway.sh",
        "install-windows.ps1",
        "install-fintetherd.cmd",
    )


def expected_pre_attach_hosted_asset_names(version: str) -> list[str]:
    """Draft assets required before macOS attach (Linux/docker hosted only)."""
    skip = set(_deferred_device_and_windows_bootstrap_names(version))
    return [n for n in expected_hosted_asset_names(version) if n not in skip]


def hosted_payload_asset_names_pre_attach(version: str) -> list[str]:
    skip = set(_deferred_device_and_windows_bootstrap_names(version))
    return [n for n in hosted_payload_asset_names(version) if n not in skip]


def parse_sha256sums_entries(text: str) -> list[tuple[str, str, str]]:
    """Return (original_line, digest_lower, name) for entry lines; skip blanks and comments."""
    entries: list[tuple[str, str, str]] = []
    for raw in text.splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split(None, 1)
        if len(parts) != 2:
            raise ValueError(f"malformed SHA256SUMS line: {raw!r}")
        digest, name = parts[0], parts[1].lstrip()
        if name.startswith("*"):
            name = name[1:]
        if not SHA256_DIGEST_RE.match(digest):
            raise ValueError(f"SHA256SUMS digest must be 64 hex chars: {raw!r}")
        if not name:
            raise ValueError(f"SHA256SUMS line missing filename: {raw!r}")
        entries.append((raw, digest.lower(), name))
    return entries


def assert_sha256sums_lists_exactly(text: str, expected_names: list[str]) -> dict[str, str]:
    """Require exactly the given payload names, one 64-hex line each. Return name -> digest."""
    entries = parse_sha256sums_entries(text)
    names = [name for _, _, name in entries]
    seen: set[str] = set()
    dups = []
    for name in names:
        if name in seen:
            dups.append(name)
        seen.add(name)
    if dups:
        raise ValueError(f"SHA256SUMS has duplicate entries: {', '.join(dups)}")
    want = list(expected_names)
    missing = [n for n in want if n not in seen]
    extras = [n for n in names if n not in set(want)]
    if missing or extras:
        bits = []
        if missing:
            bits.append(f"missing {', '.join(missing)}")
        if extras:
            bits.append(f"unexpected {', '.join(extras)}")
        raise ValueError(f"SHA256SUMS does not list the expected payload files: {'; '.join(bits)}")
    return {name: digest for _, digest, name in entries}


def sha256sums_preserving_existing(existing_text: str, local_path: Path) -> str:
    """Keep existing lines unchanged; add or replace only the line for local_path.name."""
    digest = sha256_file(local_path)
    local_name = local_path.name
    out_lines: list[str] = []
    replaced = False
    for raw in existing_text.splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            out_lines.append(raw)
            continue
        parts = stripped.split(None, 1)
        if len(parts) == 2:
            name = parts[1].lstrip()
            if name.startswith("*"):
                name = name[1:]
            if name == local_name:
                out_lines.append(f"{digest}  {local_name}")
                replaced = True
                continue
        out_lines.append(raw)
    if not replaced:
        out_lines.append(f"{digest}  {local_name}")
    return "\n".join(out_lines) + "\n"


def verify_sha256sums_present_files(directory: Path, sums_path: Path | None = None) -> None:
    """Verify checksums for files that exist in staging; do not require listed-but-absent files."""
    directory = directory.resolve()
    sums_path = sums_path or (directory / "SHA256SUMS")
    if not sums_path.is_file():
        raise ValueError(f"missing {sums_path}")
    listed: set[str] = set()
    for _raw, digest, name in parse_sha256sums_entries(sums_path.read_text(encoding="utf-8")):
        listed.add(name)
        path = directory / name
        if not path.is_file():
            continue
        if sha256_file(path) != digest:
            raise ValueError(f"checksum mismatch for {name}")
    payload = {
        p.name
        for p in directory.iterdir()
        if p.is_file() and is_release_payload_file(p.name) and p.name != "SHA256SUMS"
    }
    unlisted = sorted(payload - listed)
    if unlisted:
        raise ValueError(f"files present but missing from SHA256SUMS: {', '.join(unlisted)}")


def assert_exact_asset_set(directory: Path, expected_names: list[str]) -> None:
    want = set(expected_names)
    have = {p.name for p in directory.iterdir() if p.is_file() and is_release_payload_file(p.name)}
    missing = sorted(want - have)
    if missing:
        raise ValueError(f"missing release assets: {', '.join(missing)}")
    extras = sorted(have - want)
    if extras:
        raise ValueError(f"unexpected extra assets: {', '.join(extras)}")


def assert_release_metadata_matches(meta: dict[str, Any], *, version: str, sha: str) -> None:
    if meta.get("version") != normalize_version(version):
        raise ValueError(
            f"release-metadata.json version {meta.get('version')!r} != expected {normalize_version(version)!r}"
        )
    meta_sha = (meta.get("source_commit_sha") or "").lower()
    if meta_sha != normalize_sha(sha):
        raise ValueError(
            f"release-metadata.json source_commit_sha {meta_sha!r} != expected {normalize_sha(sha)!r}"
        )


def validate_hosted_assets_dir(directory: Path, *, version: str, sha: str) -> None:
    """Strict hosted draft set: exact names, checksums, and metadata identity."""
    assert_exact_asset_set(directory, expected_hosted_asset_names(version))
    verify_sha256sums(directory)
    meta = json.loads((directory / "release-metadata.json").read_text(encoding="utf-8"))
    assert_release_metadata_matches(meta, version=version, sha=sha)


def validate_complete_assets_dir(directory: Path, *, version: str, sha: str) -> list[str]:
    """Strict complete release set after Mac attach."""
    assert_exact_asset_set(directory, expected_complete_asset_names(version))
    verify_sha256sums(directory)
    meta = json.loads((directory / "release-metadata.json").read_text(encoding="utf-8"))
    assert_release_metadata_matches(meta, version=version, sha=sha)
    return sorted(p.name for p in directory.iterdir() if p.is_file())


def release_metadata(
    *,
    version: str,
    sha: str,
    image_ref: str,
    image_archive: str,
    scope: str = "github-actions-hybrid-hosted",
) -> dict[str, Any]:
    return {
        "version": normalize_version(version),
        "source_commit_sha": normalize_sha(sha),
        "image_ref_local": image_ref,
        "image_archive": image_archive,
        "build_scope": scope,
        "macos_device_archive": "github-actions-macos-arm64",
        "windows_device_archive": "github-actions-windows-x64",
        "notes": "Registry tag promotion is not performed during draft preparation.",
    }


def write_release_metadata(path: Path, payload: dict[str, Any]) -> None:
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def gh_api_json(
    args: list[str],
    *,
    run: Callable[..., bytes] | None = None,
    input_bytes: bytes | None = None,
) -> Any:
    runner = run or (lambda a, i=None: subprocess.check_output(["gh", "api", *a], input=i))
    raw = runner(args, input_bytes)
    return json.loads(raw)


def gh_api_bytes(
    args: list[str],
    *,
    run: Callable[..., bytes] | None = None,
    input_bytes: bytes | None = None,
) -> bytes:
    runner = run or (lambda a, i=None: subprocess.check_output(["gh", "api", *a], input=i))
    return runner(args, input_bytes)


def fetch_draft_release(
    repo: str,
    *,
    version: str,
    sha: str,
    run: Callable[..., bytes] | None = None,
) -> dict[str, Any]:
    """Find a draft release by tag and target commit (paginated list API; tag lookup 404s on drafts)."""
    tag = tag_for_version(version)
    expected_sha = normalize_sha(sha)
    page = 1
    matches: list[dict[str, Any]] = []
    while True:
        batch = gh_api_json(
            [f"repos/{repo}/releases?per_page=100&page={page}"],
            run=run,
        )
        if not isinstance(batch, list):
            raise ValueError(f"unexpected GitHub releases payload (expected list, got {type(batch).__name__})")
        for rel in batch:
            if not rel.get("draft"):
                continue
            if rel.get("tag_name") != tag:
                continue
            target = (rel.get("target_commitish") or "").lower()
            if target != expected_sha:
                continue
            matches.append(rel)
        if len(batch) < 100:
            break
        page += 1
    if not matches:
        raise ValueError(
            f"no draft release found for tag {tag!r} at commit {expected_sha} in {repo!r} (paginated releases list)"
        )
    if len(matches) > 1:
        raise ValueError(
            f"ambiguous draft releases for tag {tag!r} at commit {expected_sha} in {repo!r}: {len(matches)} matches"
        )
    return matches[0]


def download_release_asset(
    repo: str,
    asset_id: int,
    dest: Path,
    *,
    run: Callable[..., bytes] | None = None,
) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    raw = gh_api_bytes(
        ["-H", "Accept: application/octet-stream", f"repos/{repo}/releases/assets/{asset_id}"],
        run=run,
    )
    dest.write_bytes(raw)


def download_release_assets(
    release: dict[str, Any],
    repo: str,
    dest: Path,
    *,
    run: Callable[..., bytes] | None = None,
) -> None:
    """Download release payload files by asset id (works for drafts; gh release download does not)."""
    dest.mkdir(parents=True, exist_ok=True)
    for asset in release.get("assets") or []:
        name = asset.get("name") or ""
        if not is_release_payload_file(name):
            continue
        asset_id = asset.get("id")
        if asset_id is None:
            raise ValueError(f"release asset {name!r} missing id")
        download_release_asset(repo, int(asset_id), dest / name, run=run)


def download_named_release_asset(
    release: dict[str, Any],
    repo: str,
    name: str,
    dest: Path,
    *,
    run: Callable[..., bytes] | None = None,
) -> None:
    """Download a single named asset by id (works for drafts)."""
    existing = {a.get("name"): a for a in release.get("assets") or []}
    if name not in existing:
        raise ValueError(f"draft is missing asset {name!r}")
    asset_id = existing[name].get("id")
    if asset_id is None:
        raise ValueError(f"release asset {name!r} missing id")
    download_release_asset(repo, int(asset_id), dest, run=run)


def assert_draft_release_matches(release: dict[str, Any], *, version: str, sha: str) -> None:
    tag = tag_for_version(version)
    if release.get("tag_name") != tag:
        raise ValueError(f"release tag {release.get('tag_name')!r} != expected {tag!r}")
    if not release.get("draft"):
        raise ValueError("refusing to modify a published (non-draft) release")
    target = (release.get("target_commitish") or "").lower()
    if normalize_sha(sha) != target:
        raise ValueError(f"release target_commitish {target!r} != expected {normalize_sha(sha)!r}")


def draft_release_body(version: str, sha: str) -> str:
    ver = normalize_version(version)
    sha = normalize_sha(sha)
    return (
        f"Draft release v{ver} from commit `{sha}` (hybrid preparation).\n\n"
        "**Hosted (this draft):** gateway Docker images (`docker save`, linux/amd64 and linux/arm64), "
        "standalone gateway + CLI tarballs (musl, linux x64 and arm64), `fintetherd` for Linux x64, "
        "macOS arm64, and Windows x64 (plus `install-gateway.sh`, `install-windows.ps1`, and "
        "`install-fintetherd.cmd` bootstrap scripts), "
        "`release-metadata.json`, and `SHA256SUMS`.\n\n"
        "**Optional:** replace the macOS archive locally with "
        f"`scripts/attach-macos-draft-release.py --upload` (same SHA).\n\n"
        "Binaries are **unsigned**; macOS builds are **not notarized**. "
        "Publishing the draft creates the git tag. Registry image promotion is a **separate** step "
        "(see `docs/releasing.md`).\n"
    )