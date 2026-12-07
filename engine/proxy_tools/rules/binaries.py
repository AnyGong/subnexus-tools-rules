"""sing-box / mihomo binary acquisition + verification.

Compiling .srs needs `sing-box`; .mrs needs `mihomo`. ensure_binary() looks
for both in --bin-dir and, when missing or out of date, downloads the
latest stable GitHub release for the host OS/arch, verifies it against the
release's published sha256 sums, extracts it and marks it executable. It logs
and returns None rather than raising: the caller decides whether a run can go
on without the tool.

Both the "what's the latest release" lookup and the asset download reuse
fetch_source()'s cache, so they inherit its TTL and stale-fallback
behaviour: cheap to call every run, downloaded once per cache window.
"""
from __future__ import annotations

import gzip
import json
import os
import platform
import shutil
import stat
import subprocess
import tarfile
import zipfile
from pathlib import Path

from ..console import log, Level, Phase
from .fetch_cache import (CACHE_TTL_SECONDS, DOWNLOAD_CHUNK_SIZE, FETCH_TIMEOUT_SECONDS,
                          FetchError, fetch_binary_asset, fetch_source)


# ---------------------------------------------------------------------------
# sing-box / mihomo binary acquisition + verification
# Both the "what's the latest release" lookup and the asset download reuse
# fetch_source()'s cache, so they inherit its TTL and stale-fallback
# behaviour: cheap to call every run, downloaded once per cache window.

GITHUB_REPOS = {
    "sing-box": "SagerNet/sing-box",
    "mihomo": "MetaCubeX/mihomo",
}

# The two CLIs don't agree on a flag: 'sing-box version' is a subcommand,
# mihomo uses '-v'. Tried in order.
_VERSION_ARG_CANDIDATES = {
    "sing-box": (["version"], ["--version"]),
    "mihomo": (["-v"], ["version"], ["--version"]),
}

# Canonical arch name -> every token release assets are known to use for it.
_ARCH_ALIASES = {
    "amd64": ("amd64", "x86_64", "x64"),
    "arm64": ("arm64", "aarch64"),
    "386": ("386", "i386", "x86"),
    "armv7": ("armv7", "arm-7", "armhf"),
    "armv6": ("armv6",),
    "armv5": ("armv5",),
    "s390x": ("s390x",),
}


class BinAcquireError(Exception):
    """A release could not be resolved or parsed. Always caught inside
    ensure_binary()."""


def _host_os() -> str:
    system = platform.system().lower()
    if system.startswith("win"):
        return "windows"
    return system  # 'linux' / 'darwin' already match release-asset naming


def _host_arch() -> str:
    machine = platform.machine().lower()
    for canonical, aliases in _ARCH_ALIASES.items():
        if machine in aliases:
            return canonical
    return machine


def _github_release(repo: str, *, cache_dir: Path, project_root: Path, ttl_seconds: int, timeout: int) -> dict:
    """A repo's latest-stable release metadata, through the shared cache.
    GitHub's 'latest' endpoint already excludes drafts/prereleases; it's
    double-checked below anyway."""
    api_url = f"https://api.github.com/repos/{repo}/releases/latest"
    content = fetch_source(api_url, cache_dir=cache_dir, project_root=project_root,
                           ttl_seconds=ttl_seconds, timeout=timeout)
    try:
        data = json.loads(content.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise BinAcquireError(f"{repo}: malformed release metadata ({e})") from e
    if "assets" not in data:
        raise BinAcquireError(f"{repo}: unexpected API response ({data.get('message', data)})")
    if data.get("prerelease") or not data["assets"]:
        raise BinAcquireError(f"{repo}: latest release {data.get('tag_name')} has no usable assets")
    return data


def _pick_asset(assets: list, *, name_prefix: str, os_name: str, arch: str, ext_names: tuple, avoid: tuple = ()):
    """Find the release asset for this OS/arch/extension. Matches on
    substrings rather than a rigid template, since goreleaser naming
    varies between releases, and prefers the shortest match (fewest extra
    qualifiers like '-compatible' or '-legacy')."""
    arch_tokens = _ARCH_ALIASES.get(arch, (arch,))
    candidates = []
    for asset in assets:
        n = asset["name"].lower()
        if not n.startswith(name_prefix.lower()):
            continue
        if os_name not in n:
            continue
        if not any(token in n for token in arch_tokens):
            continue
        if not any(n.endswith(ext) for ext in ext_names):
            continue
        if any(bad in n for bad in avoid):
            continue
        candidates.append(asset)
    if not candidates:
        return None
    return min(candidates, key=lambda a: len(a["name"]))


def _pick_checksum_asset(assets: list):
    for asset in assets:
        n = asset["name"].lower()
        if "checksum" in n or n.endswith(".sha256") or n == "sha256sums.txt":
            return asset
    return None


def _verify_checksum(actual_hash: str, filename: str, checksum_text: str) -> bool:
    """Look `filename` up in a sha256sum-style listing and compare against
    actual_hash, computed while the asset streamed to disk. True when a
    matching line verified, False when `filename` simply isn't listed
    (the caller decides how strict to be). Raises ValueError on an actual
    mismatch, which always means refuse to install."""
    for line in checksum_text.splitlines():
        parts = line.strip().split()
        if len(parts) < 2:
            continue
        expected_hash, expected_name = parts[0].lower(), Path(parts[-1].lstrip("*")).name
        if expected_name == filename:
            if expected_hash != actual_hash.lower():
                raise ValueError(f"checksum mismatch for {filename}: release says {expected_hash}, got {actual_hash}")
            return True
    return False


def _extract_binary(tool: str, archive_path: Path, asset_name: str, dest_path: Path):
    """Pull the `tool` executable out of a release asset (.tar.gz / .zip /
    .gz / a bare binary) and write it to dest_path, marked executable.
    The archive is opened by name and the member streamed out in chunks,
    so a large release binary is never held in memory.

    Extracted to a same-directory temp file and moved into place with
    os.replace() only once fully written and made executable, so a run
    interrupted mid-extract never leaves a truncated/non-executable file
    at dest_path for a later run to mistake for an already-acquired
    binary."""
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    lower = asset_name.lower()
    wanted_names = (tool, f"{tool}.exe")
    tmp_path = dest_path.with_name(f".{dest_path.name}.tmp{os.getpid()}")

    try:
        if lower.endswith(".tar.gz") or lower.endswith(".tgz"):
            with tarfile.open(archive_path, mode="r:gz") as tar:
                member = next((m for m in tar.getmembers() if m.isfile() and Path(m.name).name in wanted_names), None)
                if member is None:
                    raise BinAcquireError(f"no '{tool}' executable found inside {asset_name}")
                src = tar.extractfile(member)
                with open(tmp_path, "wb") as out:
                    shutil.copyfileobj(src, out, length=DOWNLOAD_CHUNK_SIZE)
        elif lower.endswith(".zip"):
            with zipfile.ZipFile(archive_path) as zf:
                member = next((n for n in zf.namelist() if Path(n).name in wanted_names), None)
                if member is None:
                    raise BinAcquireError(f"no '{tool}' executable found inside {asset_name}")
                with zf.open(member) as src, open(tmp_path, "wb") as out:
                    shutil.copyfileobj(src, out, length=DOWNLOAD_CHUNK_SIZE)
        elif lower.endswith(".gz"):
            with gzip.open(archive_path, "rb") as src, open(tmp_path, "wb") as out:
                shutil.copyfileobj(src, out, length=DOWNLOAD_CHUNK_SIZE)
        else:
            shutil.copyfile(archive_path, tmp_path)  # a bare executable asset

        mode = tmp_path.stat().st_mode
        tmp_path.chmod(mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)
        os.replace(tmp_path, dest_path)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _local_version(bin_path: Path, tool: str, timeout: int = 10):
    if not bin_path.is_file() or not os.access(bin_path, os.X_OK):
        return None
    for args in _VERSION_ARG_CANDIDATES.get(tool, (["--version"],)):
        try:
            result = subprocess.run([str(bin_path), *args], capture_output=True, text=True, timeout=timeout)
        except Exception:  # noqa: BLE001 - this flag didn't work; try the next
            continue
        out = ((result.stdout or "") + (result.stderr or "")).strip()
        if out:
            return out
    return None


def ensure_binary(tool: str, *, bin_dir: Path, cache_dir: Path, project_root: Path,
                  ttl_seconds: int = CACHE_TTL_SECONDS, timeout: int = FETCH_TIMEOUT_SECONDS):
    """Ensure a working `tool` ('sing-box' or 'mihomo') exists at
    bin_dir/tool, downloading and sha256-verifying the latest stable
    release when missing or out of date. Returns its path, or None when
    one couldn't be obtained -- logged, never raised."""
    os_name = _host_os()
    exe_name = f"{tool}.exe" if os_name == "windows" else tool
    bin_path = bin_dir / exe_name

    if bin_path.is_dir():
        log(f"{tool}: {bin_path} is a directory, so the executable cannot be installed there — "
            f"pass --bin-dir with a folder that has no '{exe_name}' entry in it", level=Level.ERROR, phase=Phase.INIT)
        return None

    try:
        release = _github_release(GITHUB_REPOS[tool], cache_dir=cache_dir, project_root=project_root,
                                  ttl_seconds=ttl_seconds, timeout=timeout)
    except (FetchError, BinAcquireError) as e:
        if bin_path.is_file():
            log(f"{tool}: could not check for a newer release ({e}); reusing existing {bin_path}",
                level=Level.WARNING, phase=Phase.INIT)
            return str(bin_path)
        log(f"{tool}: could not resolve the latest release and no local binary exists at {bin_path} ({e}) "
            f"— anything needing {tool} will be skipped", level=Level.WARNING, phase=Phase.INIT)
        return None

    version = release["tag_name"]
    version_no_v = version.lstrip("v")

    local_ver = _local_version(bin_path, tool)
    if local_ver and version_no_v in local_ver:
        log(f"{tool}: {bin_path} already at {version} — reusing", level=Level.INFO, phase=Phase.INIT)
        return str(bin_path)

    if os_name == "windows":
        ext_names = (".zip",)
    elif tool == "mihomo":
        ext_names = (".gz", ".zip")
    else:
        ext_names = (".tar.gz", ".zip")
    asset = _pick_asset(release["assets"], name_prefix=tool, os_name=os_name, arch=_host_arch(),
                        ext_names=ext_names, avoid=("compatible",) if tool == "mihomo" else ())
    if asset is None:
        available = ", ".join(a["name"] for a in release["assets"])
        log(f"{tool}: no {version} release asset matches this platform ({os_name}/{_host_arch()}) "
            f"— available assets: {available}", level=Level.WARNING, phase=Phase.INIT)
        return str(bin_path) if bin_path.is_file() else None

    try:
        asset_path, asset_sha256 = fetch_binary_asset(asset["browser_download_url"], cache_dir=cache_dir,
                                                      ttl_seconds=ttl_seconds, timeout=timeout,
                                                      progress_label=f"{tool} {version}")
    except FetchError as e:
        log(f"{tool}: failed to download {asset['name']}: {e}", level=Level.WARNING, phase=Phase.INIT)
        return str(bin_path) if bin_path.is_file() else None

    checksum_asset = _pick_checksum_asset(release["assets"])
    if checksum_asset is not None:
        try:
            checksum_text = fetch_source(checksum_asset["browser_download_url"], cache_dir=cache_dir,
                                         project_root=project_root, ttl_seconds=ttl_seconds,
                                         timeout=timeout).decode("utf-8", errors="replace")
            if _verify_checksum(asset_sha256, asset["name"], checksum_text):
                log(f"{tool}: sha256 verified for {asset['name']}", level=Level.SUCCESS, phase=Phase.INIT)
            else:
                log(f"{tool}: {asset['name']} isn't listed in {checksum_asset['name']} — installing unverified",
                    level=Level.WARNING, phase=Phase.INIT)
        except ValueError as e:
            log(f"{tool}: {e} — refusing to install a corrupted/tampered download", level=Level.ERROR, phase=Phase.INIT)
            return str(bin_path) if bin_path.is_file() else None
    else:
        log(f"{tool}: release {version} has no checksum file — installing {asset['name']} unverified",
            level=Level.WARNING, phase=Phase.INIT)

    try:
        _extract_binary(tool, asset_path, asset["name"], bin_path)
    except (BinAcquireError, tarfile.TarError, zipfile.BadZipFile, OSError) as e:
        log(f"{tool}: failed to extract executable from {asset['name']}: {e}", level=Level.ERROR, phase=Phase.INIT)
        return str(bin_path) if bin_path.is_file() else None

    installed_ver = _local_version(bin_path, tool)
    first_line = installed_ver.splitlines()[0] if installed_ver else ""
    log(f"{tool}: installed {version} to {bin_path}" + (f" ({first_line})" if first_line else ""),
        level=Level.SUCCESS, phase=Phase.INIT)
    return str(bin_path)