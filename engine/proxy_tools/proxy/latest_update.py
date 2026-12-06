"""The "LatestUpdate" node: a direct-connect node/line showing the UTC+8
timestamp of the last time a subscription was actually fetched (fresh
content, not a cache hit) as part of a successful build.

Persistence: resolve_latest_update() only COMPUTES this run's value. The
caller -- which alone knows whether the whole task succeeded -- calls
save_latest_update_state() once afterwards, so a run that fails partway
through never locks in a new timestamp.

Called from proxy/pipeline.py (resolve/save) and, for the tag helpers,
from plan.py and outputs.py.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from ..console import log, Level
from ..file_io import atomic_write_text


LATEST_UPDATE_NODE_NAME = "🕐"
_LATEST_UPDATE_TIME_FORMAT = "%Y-%m-%d %H:%M:%S"
_UTC8 = timezone(timedelta(hours=8))


def format_latest_update_time(dt: datetime | None = None) -> str:
    """`dt` (default: now) as UTC+8 "YYYY-MM-DD HH:MM:SS". A naive `dt`
    is assumed to already be UTC."""
    dt = dt if dt is not None else datetime.now(timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(_UTC8).strftime(_LATEST_UPDATE_TIME_FORMAT)


def load_latest_update_state(path: Path) -> str | None:
    """Read the timestamp persisted by a previous successful run. Returns
    None when the file is missing/unreadable/empty, in which case callers
    fall back to "now"."""
    if not path.exists():
        return None
    try:
        text = path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        log(f"could not read LatestUpdate state file {path}: {exc}; "
            f"treating as unset", level=Level.WARNING)
        return None
    return text or None


def save_latest_update_state(path: Path, value: str) -> None:
    """Persist `value` for future runs. Call ONLY once the entire task
    has finished successfully -- see the note above."""
    atomic_write_text(path, value)


def resolve_latest_update(state_path: Path, *, fetched_fresh_content: bool) -> str:
    """This build's display value: "now" when `fetched_fresh_content`,
    else whatever the last fresh run persisted -- falling back to "now"
    only when nothing has ever been persisted."""
    if fetched_fresh_content:
        return format_latest_update_time()
    return load_latest_update_state(state_path) or format_latest_update_time()


def latest_update_node_tag(value: str) -> str:
    """The node's tag string, e.g. "LatestUpdate: 2026-09-01 12:12:12".
    write_singbox()/write_surge() need the bare tag (not yet wrapped as
    an outbound/line) for the pool a special_groups "source": "node"
    pattern matches against."""
    return f"{LATEST_UPDATE_NODE_NAME}{value}"
