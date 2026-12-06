"""Shared low-level file/URL I/O, used across both pipelines (proxy/ and
rules/) plus the assemble stage.

Two halves:

- Best-effort *readers* (used mainly by the assemble stage --
  assemble/build.py, assemble/interfaces.py, assemble/verify.py): never
  raise, just log an ERROR and return None so a missing/unreadable/malformed SOURCE
  contributes nothing to its half of a merge instead of aborting.

- `atomic_write_text` / `atomic_write_bytes`: every module that writes a
  final or generated artifact (dist/*, generated/**, the subscription
  cache, an extracted binary) should write through these rather than
  `Path.write_text`/`write_bytes` directly. They write to a same-directory
  temp file and `os.replace()` it into place, so a process killed
  mid-write (OOM, a cancelled CI job, disk full) never leaves a
  truncated/corrupt file where a reader -- including an end-user's proxy
  client reading dist/mihomo.yaml, or a later run reusing a cached
  subscription within its TTL -- expects a complete one."""
from __future__ import annotations

import json
import os
import urllib.request
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError

from .console import log, Level
from .paths import BUILD_FAILURE_FILE

# Default timeout for fetch_url_text() -- used when the rules aggregates'
# local snapshot directory doesn't exist and they're fetched fresh instead.
RULES_FETCH_TIMEOUT_SECONDS = 15


def read_text(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8")
    except OSError as exc:
        log(f"could not read {path}: {exc}", level=Level.ERROR)
        return None


def parse_json(text: str | None, source_desc: str) -> Any | None:
    if text is None:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        log(f"could not parse {source_desc} as JSON: {exc}", level=Level.ERROR)
        return None


def read_json(path: Path) -> Any | None:
    return parse_json(read_text(path), str(path))


def _atomic_replace(path: Path, tmp_path: Path, write_fn) -> None:
    """Shared body for the two atomic_write_* helpers below: run
    write_fn(tmp_path), then os.replace(tmp_path, path); clean up the temp
    file on any failure so a half-written .tmp file never lingers."""
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        write_fn(tmp_path)
        os.replace(tmp_path, path)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def atomic_write_text(path: Path, content: str, *, encoding: str = "utf-8") -> None:
    """Path.write_text(), but crash-safe: content lands at `path` in one
    atomic rename, so a reader never observes a partial write. Raises on
    failure -- same as Path.write_text -- callers that want best-effort
    semantics should catch OSError themselves, as several already do."""
    tmp_path = path.with_name(f".{path.name}.tmp{os.getpid()}")

    def _write(tp: Path) -> None:
        with open(tp, "w", encoding=encoding) as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())

    _atomic_replace(path, tmp_path, _write)


def atomic_write_bytes(path: Path, content: bytes) -> None:
    """Path.write_bytes(), but crash-safe -- see atomic_write_text()."""
    tmp_path = path.with_name(f".{path.name}.tmp{os.getpid()}")

    def _write(tp: Path) -> None:
        with open(tp, "wb") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())

    _atomic_replace(path, tmp_path, _write)


def write_build_failure_file(dist_dir: Path, message: str) -> None:
    """Best-effort write of dist/build_failure.txt, the reason a run stopped. Never raises -- a
    failure reporting a failure must not become the reason CI has nothing useful to email."""
    try:
        atomic_write_text(dist_dir / BUILD_FAILURE_FILE.name, message.rstrip("\n") + "\n")
    except OSError as exc:
        log(f"could not write build failure file in {dist_dir}: {exc}", level=Level.ERROR)


def fetch_url_text(url: str, timeout: int = RULES_FETCH_TIMEOUT_SECONDS) -> str | None:
    """Best-effort HTTP GET -- never raises, just logs + returns None."""
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            charset = resp.headers.get_content_charset() or "utf-8"
            return resp.read().decode(charset)
    except (URLError, HTTPError, TimeoutError, OSError, ValueError, UnicodeDecodeError) as exc:
        log(f"could not fetch {url}: {exc}", level=Level.ERROR)
        return None


def load_rules_text(rules_source_dir: Path, local_relpath: str, remote_url: str,
                     timeout: int = RULES_FETCH_TIMEOUT_SECONDS) -> tuple[str | None, str]:
    """Return (content, source_desc) for one of the rules aggregates.

    Read from `rules_source_dir/local_relpath` when that directory
    exists -- `rules_source_dir` is generated/rules by default.
    Otherwise fetched fresh from remote_url over HTTP, with no on-disk
    caching. Either path can return None, which the caller treats like
    any other missing best-effort source.
    """
    if rules_source_dir.is_dir():
        local_path = rules_source_dir / local_relpath
        return read_text(local_path), str(local_path)

    log(f"{rules_source_dir} does not exist -- fetching {local_relpath} from {remote_url}",
        level=Level.NOTE)
    return fetch_url_text(remote_url, timeout), remote_url
