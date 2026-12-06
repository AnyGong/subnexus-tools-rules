"""Which published snapshot the rules directory holds, so the next run of the rules stage can skip pulling it again.

The rules the remote repository publishes are rebuilt on a schedule, so most runs find the tag they already hold. The
record says which tag the directory was pulled (or published) as, which platforms it covers and the digest of the local
rule-set inputs it was checked against (route_output.rules_digest()). A run that finds the same latest tag and the same
digest has nothing to pull: the directory is current, and the check costs one tag lookup.

The record lives beside the rules directory, like publish.json, never inside it: the directory is published as it is.
It is removed before anything in the directory changes and written last, after the directory is whole, so a run that
dies halfway leaves no record and the next run pulls again. It is only ever a shortcut: any doubt (no record, a
different tag or digest, a platform or file missing) means the normal pull.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from ..console import log, Level, Phase
from ..platforms import MIHOMO, SINGBOX, SURGE

RECORD_NAME = "rules-sync.json"

# The aggregate each platform's configs are merged from, flat at the root of the rules directory.
_AGGREGATES = {SURGE: "surge.conf", SINGBOX: "singbox.json", MIHOMO: "mihomo.yaml"}


@dataclass(frozen=True)
class SyncState:
    """`tag` is a release tag, `cdn_base` the CDN base its URLs carry, `digest` what the local inputs hashed to when
    the directory was checked against them, `platforms` the platforms whose files the directory holds."""
    tag: str
    cdn_base: str
    digest: str
    platforms: tuple[str, ...]


def state_path(rules_dir: Path) -> Path:
    return rules_dir.parent / RECORD_NAME


def write_state(rules_dir: Path, state: SyncState) -> None:
    from ..file_io import atomic_write_text
    body = {"tag": state.tag, "cdn_base": state.cdn_base, "digest": state.digest, "platforms": list(state.platforms)}
    try:
        atomic_write_text(state_path(rules_dir), json.dumps(body, ensure_ascii=False, indent=2) + "\n")
    except OSError as exc:
        log(f"could not write {state_path(rules_dir)}: {exc} -- the next run pulls again",
            level=Level.WARNING, phase=Phase.PUBLISH)


def clear_state(rules_dir: Path) -> None:
    try:
        state_path(rules_dir).unlink(missing_ok=True)
    except OSError as exc:
        log(f"could not remove {state_path(rules_dir)}: {exc}", level=Level.WARNING, phase=Phase.PUBLISH)


def read_state(rules_dir: Path) -> SyncState | None:
    """The record of the last run that left the directory whole, or None when there is none or it is unusable."""
    path = state_path(rules_dir)
    try:
        body = json.loads(path.read_text(encoding="utf-8"))
        tag, cdn_base, digest, platforms = body["tag"], body["cdn_base"], body["digest"], body["platforms"]
    except FileNotFoundError:
        return None
    except (OSError, ValueError, KeyError, TypeError):
        return None
    if (not all(isinstance(v, str) and v for v in (tag, cdn_base, digest)) or not isinstance(platforms, list)
            or not all(isinstance(p, str) for p in platforms)):
        return None
    return SyncState(tag, cdn_base, digest, tuple(platforms))


def holds(state: SyncState | None, rules_dir: Path, *, tag: str, digest: str | None,
          platforms: tuple[str, ...]) -> bool:
    """Whether the directory is still exactly the snapshot `tag` for the local inputs `digest`, with the files of every
    platform asked for. The files are looked at, not just the record: a directory someone cleaned is pulled again."""
    if state is None or digest is None or state.tag != tag or state.digest != digest:
        return False
    if not set(platforms) <= set(state.platforms):
        return False
    if not (rules_dir / "rules.sha256").is_file():
        return False
    return all((rules_dir / _AGGREGATES[p]).is_file() for p in platforms)
