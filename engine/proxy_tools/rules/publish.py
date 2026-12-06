"""Pulling helpers for the rules stage: resolving the latest published tag on the rules CDN repo and pulling a snapshot
from it via a shallow git fetch. What the repository publishes is built by its workflow (task.py) and checked against
the workspace by repo_sync.py before anything here pulls it.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from ..platforms import MIHOMO, PLATFORMS, SINGBOX, SURGE
from .fetch_cache import FetchError

# Set (to anything non-empty) to make resolve_latest_tag() fail without a
# network call. See its docstring.
OFFLINE_ENV = "PROXY_TOOLS_OFFLINE"

# owner/repo -> the latest tag this process already looked up. A run asks several times (the rules stage, the
# assemble stage's placeholders and ref rewriting); the answer is the same for the whole run, except after this
# process publishes a tag itself (forget_latest_tag()).
_LATEST_TAGS: dict[str, str] = {}


def forget_latest_tag(owner_repo: str) -> None:
    """Drops what resolve_latest_tag() remembers for `owner_repo`: a tag was just published, so the latest changed."""
    _LATEST_TAGS.pop(owner_repo, None)


def resolve_latest_tag(owner_repo: str, timeout: int) -> str:
    """The most recently published tag on `owner_repo`, via `git ls-remote
    --tags` -- refs only, no clone, no API call, no token. Tags here are
    always v<YYYYMMDD>_<HHMMSS><ms>, fixed-width and zero-padded, so
    lexicographic and chronological order coincide and taking the greatest
    name is exactly taking the most recent.

    The answer is kept for the life of the process (a run is one process), so the stages of a run look it up once;
    only a successful lookup is kept.

    Raises FetchError straight away when PROXY_TOOLS_OFFLINE is set -- the
    preflight dry-run (preflight/) sets it so that no stage it drives
    touches the network; every caller already treats a FetchError here as
    "fall back to the branch URL"."""
    if os.environ.get(OFFLINE_ENV):
        raise FetchError(f"offline mode ({OFFLINE_ENV} is set): not listing tags on {owner_repo}")
    if owner_repo in _LATEST_TAGS:
        return _LATEST_TAGS[owner_repo]
    url = f"https://github.com/{owner_repo}.git"
    try:
        result = subprocess.run(
            ["git", "ls-remote", "--tags", "--refs", url],
            capture_output=True, text=True, timeout=timeout, check=True,
        )
    except (OSError, subprocess.SubprocessError) as e:
        raise FetchError(f"failed to list tags on {owner_repo}: {e}") from e
    tags = []
    for line in result.stdout.splitlines():
        line = line.strip()
        if not line or "\t" not in line:
            continue
        _, ref = line.split("\t", 1)
        if ref.startswith("refs/tags/"):
            tags.append(ref[len("refs/tags/"):])
    if not tags:
        raise FetchError(
            f"{owner_repo} has no published tags to pull a snapshot from -- "
            f"its rules workflow has not published one yet. Check that GitHub "
            f"Actions is enabled for the repository and that the workflow ran "
            f"successfully."
        )
    _LATEST_TAGS[owner_repo] = max(tags)
    return _LATEST_TAGS[owner_repo]


def _git_repo_url(owner_repo: str) -> str:
    return f"https://github.com/{owner_repo}.git"


def _run_git(args: list, *, cwd: Path, timeout: int, step: str, owner_repo: str, tag: str):
    """Run one git subcommand for the snapshot pull, collapsing every
    failure mode (missing binary, network error, non-zero exit, timeout)
    into a single FetchError so callers don't need to know git's own
    exception types."""
    try:
        result = subprocess.run(args, cwd=cwd, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError as e:
        raise FetchError(f"'git' not found on PATH -- needed to {step} {owner_repo}@{tag}") from e
    except subprocess.TimeoutExpired as e:
        raise FetchError(f"timed out trying to {step} {owner_repo}@{tag}") from e
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "unknown git error").strip()
        raise FetchError(f"failed to {step} {owner_repo}@{tag}: {detail}")
    return result


def _atomic_copy(src: Path, dest: Path) -> None:
    """Copy src to dest via a '.part' sibling renamed on success, so a
    failure partway through this snapshot pull leaves every
    already-succeeded file in place -- each independently a complete
    artifact."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = dest.with_name(dest.name + ".part")
    shutil.copyfile(src, tmp_path)
    tmp_path.replace(dest)


def pull_published_snapshot(*, owner_repo: str, tag: str, dest_dir: Path, timeout: int,
                            platforms: tuple = PLATFORMS, git_ref: str | None = None):
    """The local-run replacement for the full fetch + compile pipeline.

    Rather than re-fetching every source and recompiling -- or pulling the
    whole published snapshot as a tarball -- this fetches just what a
    local run needs: for each platform in `platforms`, its aggregate config
    plus every per-block file under its `singbox/`, `surge/` or `mihomo/`
    directory (a tag published before `surge/` or `mihomo/` existed simply
    lacks it), via a shallow `git fetch --depth 1 origin
    refs/tags/<tag>` against the rules repository itself. A platform left
    out of `platforms` has nothing copied and none of its required files
    checked for. No jsDelivr dependency -- no Data API listing call, no
    per-file CDN download.

    Pinning the fetch to the immutable `tag` guarantees the whole pulled
    set reflects one snapshot, even if the workflow publishes again
    mid-fetch. `git_ref` is
    the full ref actually fetched -- "refs/tags/<tag>" by default; the
    caller passes "refs/heads/main" (with `tag="main"` as its label) when
    settings.json's 'rules_cdn_ref' is "main" (see local_pull.py), which
    gives up that immutability on purpose.

    Writes into `dest_dir`, deliberately separate from --rules-dir: this
    is a pulled mirror, not a build output.

    Also pulls `rules.sha256` when the tag has one (see write_rules_hash())
    and returns its content -- the sha256 rules.toml had when this tag was
    built -- or None for an older tag published before that file existed.
    The caller uses this to tell whether the tag still matches the
    rules.toml on disk right now.

    Raises FetchError on any failure. The fetch and checkout happen in a
    scratch repo under a fresh temp directory (always cleaned up
    afterwards); only once that has fully succeeded are files copied out
    into `dest_dir`, each via a '.part' sibling renamed on success, so a
    failure partway through that copy still leaves every already-succeeded
    file in place -- each is independently a complete artifact."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    repo_url = _git_repo_url(owner_repo)
    git_ref = git_ref or f"refs/tags/{tag}"

    with tempfile.TemporaryDirectory(prefix="rules-snapshot-") as tmp:
        scratch = Path(tmp)
        _run_git(["git", "init", "-q", str(scratch)], cwd=scratch, timeout=timeout,
                 step="initialize a scratch repo for", owner_repo=owner_repo, tag=tag)
        # --depth 1 fetches only the tagged commit's tree, not any history.
        _run_git(["git", "fetch", "--depth", "1", "--quiet", repo_url, git_ref],
                 cwd=scratch, timeout=timeout, step="fetch", owner_repo=owner_repo, tag=tag)
        _run_git(["git", "checkout", "-q", "FETCH_HEAD", "--", "."],
                 cwd=scratch, timeout=timeout, step="check out", owner_repo=owner_repo, tag=tag)

        # Kept in lockstep with write_route_configs()'s layout: every
        # aggregate is flat at the root, its per-block files in a directory
        # named after the platform. The surge and singbox aggregates are
        # required of a tag; mihomo's, and every surge/mihomo per-block
        # file, are optional because older tags lack them.
        if SINGBOX in platforms:
            singbox_src_dir = scratch / "singbox"
            singbox_names = (sorted(p.name for p in singbox_src_dir.glob("*") if p.is_file())
                             if singbox_src_dir.is_dir() else [])
            if not singbox_names:
                raise FetchError(f"{owner_repo}@{tag} published no files under singbox/ -- nothing to pull")

        for platform, aggregate in ((SURGE, "surge.conf"), (SINGBOX, "singbox.json")):
            if platform not in platforms:
                continue
            src = scratch / aggregate
            if not src.is_file():
                raise FetchError(f"{owner_repo}@{tag} has no {aggregate} at its root")
            _atomic_copy(src, dest_dir / aggregate)

        if SINGBOX in platforms:
            for name in singbox_names:
                _atomic_copy(singbox_src_dir / name, dest_dir / "singbox" / name)

        if MIHOMO in platforms:
            mihomo_aggregate = scratch / "mihomo.yaml"
            if mihomo_aggregate.is_file():
                _atomic_copy(mihomo_aggregate, dest_dir / "mihomo.yaml")
        for subdir in (SURGE, MIHOMO):
            src_dir = scratch / subdir
            if subdir in platforms and src_dir.is_dir():
                for path in sorted(p for p in src_dir.glob("*") if p.is_file()):
                    _atomic_copy(path, dest_dir / subdir / path.name)

        rules_hash_src = scratch / "rules.sha256"
        if not rules_hash_src.is_file():
            return None
        published_rules_hash = rules_hash_src.read_text(encoding="utf-8").strip()
        _atomic_copy(rules_hash_src, dest_dir / "rules.sha256")
        return published_rules_hash


def cleanup_tmp_dir(tmp_dir: Path):
    if not tmp_dir.exists():
        return
    try:
        for f in tmp_dir.iterdir():
            f.unlink(missing_ok=True)
        tmp_dir.rmdir()
    except OSError:
        pass  # best-effort; leftover tmp files never affect the output