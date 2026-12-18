"""HTTP fetching with an on-disk cache, plus parsing a fetched source
(.json / .conf / .yaml / .srs) into a sing-box document.

Cache contract
--------------
Remote sources are cached on disk keyed by URL. A fresh entry is used
without touching the network; a stale or missing one triggers a live
re-fetch. A failed re-fetch attempt is retried a couple of times with
doubling backoff (FETCH_MAX_ATTEMPTS) before it's treated as failed --
most failures here are a dropped connection or a slow host timing out,
not a broken URL. If every attempt fails but a cached copy exists, the
cached content is used and the run continues with a WARNING. If every
attempt fails with no cached fallback at all, the run aborts -- there is
nothing safe to build from.

Every download streams straight to its cache file in fixed-size chunks
rather than buffering the response in memory, which is what keeps peak
memory bounded for large rule lists and release binaries. Requests to
github.com / githubusercontent.com are authenticated automatically when
GITHUB_TOKEN is set, which raises the rate limit and tends to get faster
asset delivery.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

from ..console import log, Level, Phase
from ..file_io import atomic_write_bytes, atomic_write_text
from .formats import convert_conf_to_ruleset, convert_yaml_to_ruleset

CACHE_TTL_SECONDS = 3600
FETCH_TIMEOUT_SECONDS = 20
# The sing-box headless rule fields a rule-set keeps; any other field of a source is reported as skipped and dropped
# (_json_ruleset_stats). Each field belongs to exactly one rule kind (rule_types.TYPE_FIELDS).
MERGE_FIELDS = ("domain", "domain_suffix", "domain_keyword", "ip_cidr",
                "process_name", "process_path", "process_path_regex")


# ---------------------------------------------------------------------------
# Fetch + disk cache
# ---------------------------------------------------------------------------

class FetchError(Exception):
    """A source could not be fetched and no cached fallback exists. Fatal
    -- the caller aborts the whole run."""


# Fixed chunk size for every streamed read/write here; this is what bounds
# peak memory regardless of how large a source or release asset is.
DOWNLOAD_CHUNK_SIZE = 256 * 1024  # 256 KiB

# A misconfigured or redirected URL streaming something huge aborts here
# rather than filling the disk.
MAX_FETCH_BYTES = 300 * 1024 * 1024  # 300 MB

PROGRESS_LOG_INTERVAL = 2.0  # seconds between progress lines per download

# A live fetch gets this many total attempts before falling back to cache
# (or raising, if there's no cache) -- see _fetch_with_cache(). Backoff
# doubles between attempts, starting at FETCH_RETRY_BACKOFF_SECONDS.
FETCH_MAX_ATTEMPTS = 3
FETCH_RETRY_BACKOFF_SECONDS = 1.0

# Bounded so a block with many large sources can't have an unlimited
# number of downloads in flight competing for memory and bandwidth.
DEFAULT_FETCH_CONCURRENCY = 5

# Hosts given an Authorization header when GITHUB_TOKEN is set, raising
# api.github.com's rate limit from 60/hour to 5000/hour.
_GITHUB_TOKEN_HOSTS_EXACT = {
    "github.com", "api.github.com", "codeload.github.com",
}
_GITHUB_TOKEN_HOSTS_SUFFIX = ".githubusercontent.com"


def _is_github_host(url: str) -> bool:
    try:
        host = urllib.parse.urlsplit(url).netloc.lower()
    except ValueError:
        return False
    return host in _GITHUB_TOKEN_HOSTS_EXACT or host.endswith(_GITHUB_TOKEN_HOSTS_SUFFIX)


def _request_headers(url: str) -> dict:
    headers = {"User-Agent": "proxy-tools/2.0"}
    if _is_github_host(url):
        token = os.environ.get("GITHUB_TOKEN")
        if token:
            headers["Authorization"] = f"Bearer {token}"
    return headers


def _cache_key(url: str) -> str:
    return hashlib.sha256(url.encode("utf-8")).hexdigest()[:16]


def _cache_paths(cache_dir: Path, url: str):
    key = _cache_key(url)
    return cache_dir / f"{key}.body", cache_dir / f"{key}.meta.json"


def _load_cache_meta(cache_dir: Path, url: str):
    """The cache entry's fetched_at, or None when there's no usable entry
    -- including a deleted body, which must force a live re-fetch. Never
    touches the (possibly large) cached body just to check its age."""
    body_path, meta_path = _cache_paths(cache_dir, url)
    if not body_path.exists() or not meta_path.exists():
        return None
    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        return float(meta["fetched_at"])
    except (OSError, ValueError, KeyError, json.JSONDecodeError):
        return None


def _write_cache_meta(cache_dir: Path, url: str):
    _, meta_path = _cache_paths(cache_dir, url)
    atomic_write_text(meta_path, json.dumps({"url": url, "fetched_at": time.time()}))


def _sha256_of_file(path: Path) -> str:
    hasher = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(DOWNLOAD_CHUNK_SIZE)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def _stream_download(url: str, dest_path: Path, timeout: int, *, progress_label: str = None):
    """Stream an HTTP GET straight to dest_path in fixed-size chunks
    rather than buffering the body in memory. Writes to a '.part' sibling
    and renames on success, so an interrupted download never leaves a
    corrupt cache entry. Returns (bytes_written, sha256_hex); the hash is
    computed as chunks stream past, so verifying a binary's checksum never
    needs a second full read."""
    req = urllib.request.Request(url, headers=_request_headers(url))
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = dest_path.with_name(dest_path.name + ".part")
    written = 0
    hasher = hashlib.sha256()
    last_log = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            total = resp.headers.get("Content-Length")
            total = int(total) if total and total.isdigit() else None
            with open(tmp_path, "wb") as f:
                while True:
                    chunk = resp.read(DOWNLOAD_CHUNK_SIZE)
                    if not chunk:
                        break
                    f.write(chunk)
                    hasher.update(chunk)
                    written += len(chunk)
                    if written > MAX_FETCH_BYTES:
                        raise FetchError(
                            f"{url}: response exceeded the {MAX_FETCH_BYTES // (1024 * 1024)}MB "
                            f"safety cap -- aborting instead of risking an out-of-memory run")
                    if progress_label:
                        now = time.monotonic()
                        if now - last_log >= PROGRESS_LOG_INTERVAL:
                            last_log = now
                            if total:
                                log(f"{progress_label}: {written / 1_048_576:.1f}/{total / 1_048_576:.1f} MB "
                                    f"({written * 100 // total}%)",
                                    level=Level.DEBUG, phase=Phase.FETCH, indent=1)
                            else:
                                log(f"{progress_label}: {written / 1_048_576:.1f} MB downloaded",
                                    level=Level.DEBUG, phase=Phase.FETCH, indent=1)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    tmp_path.replace(dest_path)
    return written, hasher.hexdigest()


def _fetch_with_cache(url: str, *, cache_dir: Path, ttl_seconds: int, timeout: int,
                      progress_label: str = None):
    """Cache/TTL/live-fallback logic for one http(s) URL -- see the module
    docstring's cache contract. Returns (body_path, sha256_hex); callers
    needing the content read body_path themselves, while callers only
    installing a file never hold its bytes in memory at all.

    A failed attempt is retried up to FETCH_MAX_ATTEMPTS times with
    doubling backoff before falling back to cache (or raising) -- most
    failures at this layer are a dropped connection or a slow host timing
    out, not a fundamentally broken URL, so one bad attempt shouldn't cost
    a whole source its live data when a moment later would have worked.
    A FetchError from _stream_download (the MAX_FETCH_BYTES safety cap) is
    never retried: it means the response itself is the problem, so trying
    again would just reproduce it three times over."""
    cache_dir.mkdir(parents=True, exist_ok=True)
    body_path, _ = _cache_paths(cache_dir, url)
    fetched_at = _load_cache_meta(cache_dir, url)
    if fetched_at is not None:
        age = time.time() - fetched_at
        if age < ttl_seconds:
            log(f"cache hit ({int(age)}s old, ttl {ttl_seconds}s): {url}",
                level=Level.DEBUG, phase=Phase.FETCH)
            return body_path, _sha256_of_file(body_path)

    last_error = None
    for attempt in range(1, FETCH_MAX_ATTEMPTS + 1):
        try:
            _written, sha256_hex = _stream_download(url, body_path, timeout,
                                                    progress_label=progress_label or url)
            _write_cache_meta(cache_dir, url)
            return body_path, sha256_hex
        except Exception as e:  # noqa: BLE001 - any network/stream failure handled the same way
            last_error = e
            if isinstance(e, FetchError) or attempt == FETCH_MAX_ATTEMPTS:
                break
            backoff = FETCH_RETRY_BACKOFF_SECONDS * (2 ** (attempt - 1))
            log(f"fetch attempt {attempt}/{FETCH_MAX_ATTEMPTS} failed for {url} ({e}); "
                f"retrying in {backoff:.0f}s", level=Level.WARNING, phase=Phase.FETCH)
            time.sleep(backoff)

    if fetched_at is not None:
        age_h = (time.time() - fetched_at) / 3600
        log(f"live fetch failed for {url} ({last_error}); using cached copy from "
            f"{age_h:.1f}h ago and continuing",
            level=Level.WARNING, phase=Phase.FETCH)
        return body_path, _sha256_of_file(body_path)
    raise FetchError(f"failed to fetch {url}: {last_error}") from last_error


def url_to_remote_path(url: str) -> str:
    """Turn an http(s) URL into a relative path mirroring it -- the scheme
    is dropped and host/path/query become the path as-is. Used only to lay
    out the browsable remote/ mirror. Callers must still check the result
    stays inside the intended root, since a query string or odd upstream
    path could contain '..' segments."""
    return re.sub(r"^https?://", "", url)


def write_remote_copy(raw_url: str, content: bytes, *, remote_dir: Path) -> None:
    """Best-effort mirror of one source's raw bytes under remote_dir, at
    the path derived from its ORIGINAL rules.toml URL rather than the
    raw-converted one actually fetched -- so the layout matches what a
    human clicking that URL would expect. Skipped with a WARNING for
    anything not http(s), or whose path would escape remote_dir; this is
    a convenience output and shouldn't abort a build."""
    if not raw_url.startswith("http"):
        return
    rel_path = url_to_remote_path(raw_url)
    dest = (remote_dir / rel_path).resolve()
    try:
        dest.relative_to(remote_dir.resolve())
    except ValueError:
        log(f"skipping remote mirror for {raw_url}: derived path escapes {remote_dir}",
            level=Level.WARNING, phase=Phase.WRITE, indent=1)
        return
    try:
        atomic_write_bytes(dest, content)
    except OSError as e:
        log(f"skipping remote mirror for {raw_url}: {e}", level=Level.WARNING, phase=Phase.WRITE, indent=1)


def fetch_source(url_or_path: str, *, cache_dir: Path, project_root: Path,
                 ttl_seconds: int = CACHE_TTL_SECONDS,
                 timeout: int = FETCH_TIMEOUT_SECONDS,
                 progress_label: str = None) -> bytes:
    """Fetch one already-normalised source and return its raw bytes -- see
    the module docstring's cache contract. Local paths are read straight
    from disk relative to `project_root` and never cached; a missing one
    is always fatal, since it ships with the repo."""
    if not url_or_path.startswith("http"):
        local_path = (project_root / url_or_path).resolve()
        if not local_path.is_file():
            raise FetchError(f"local source not found: {url_or_path} (resolved: {local_path})")
        return local_path.read_bytes()

    body_path, _sha256_hex = _fetch_with_cache(url_or_path, cache_dir=cache_dir, ttl_seconds=ttl_seconds,
                                               timeout=timeout, progress_label=progress_label)
    return body_path.read_bytes()


def fetch_binary_asset(url: str, *, cache_dir: Path, ttl_seconds: int, timeout: int,
                       progress_label: str = None):
    """Like fetch_source, but returns the cache path and its sha256 rather
    than the bytes, so a multi-ten-megabyte archive is never held in
    memory. _extract_binary() reads straight from that path."""
    return _fetch_with_cache(url, cache_dir=cache_dir, ttl_seconds=ttl_seconds, timeout=timeout,
                             progress_label=progress_label)

# ---------------------------------------------------------------------------
# Source parsing (.json / .conf / .yaml / .srs -> sing-box doc)
# ---------------------------------------------------------------------------

def _decompile_srs(sing_box_bin: str, srs_bytes: bytes, tmp_dir: Path) -> dict:
    """Decompile a binary .srs back into a sing-box document so its rules
    merge like any other source. Raises RuntimeError on any failure, which
    the caller treats as a per-source skip."""
    tmp_dir.mkdir(parents=True, exist_ok=True)
    stem = uuid.uuid4().hex[:8]
    srs_tmp = tmp_dir / f"decompile_{stem}.srs"
    json_tmp = tmp_dir / f"decompile_{stem}.json"
    srs_tmp.write_bytes(srs_bytes)
    try:
        result = subprocess.run(
            [sing_box_bin, "rule-set", "decompile", str(srs_tmp), "-o", str(json_tmp)],
            capture_output=True, text=True, timeout=60,
        )
    except FileNotFoundError:
        raise RuntimeError(f"'{sing_box_bin}' binary not found on PATH")
    except subprocess.TimeoutExpired:
        raise RuntimeError("decompile timed out after 60s")
    finally:
        srs_tmp.unlink(missing_ok=True)

    try:
        if result.returncode != 0:
            raise RuntimeError((result.stderr or result.stdout or "unknown decompile error").strip())
        return json.loads(json_tmp.read_text(encoding="utf-8"))
    finally:
        json_tmp.unlink(missing_ok=True)


def _json_ruleset_stats(doc: dict) -> dict:
    """Visibility into a raw .json/.srs source's rule fields.

    .json and .srs sources become sing-box documents verbatim, so any
    field outside MERGE_FIELDS -- domain_regex, source_ip_cidr, network,
    a nested AND/OR rule -- would be dropped at merge time with no trace,
    unlike the skipped-line warnings .conf/.yaml already produce. Returns
    the same {"skipped_count", "skipped_lines"} shape so existing logging
    covers this case too; here those are field NAMES, sorted."""
    unknown_fields: set[str] = set()
    for rule in doc.get("rules", []) or []:
        if isinstance(rule, dict):
            unknown_fields.update(k for k in rule if k not in MERGE_FIELDS)
    return {
        "converted_counts": {},
        "skipped_count": len(unknown_fields),
        "skipped_lines": sorted(unknown_fields),
    }


def source_needs_sing_box(source_url: str) -> bool:
    """True when parsing this source needs the sing-box binary: a compiled
    .srs has to be decompiled back into a document before it can be merged,
    whichever client format the build is for. Every other source format is
    parsed in-process."""
    return Path(source_url.split("?", 1)[0]).suffix.lower() == ".srs"


def parse_source(source_url: str, content: bytes, *, sing_box_bin: str, tmp_dir: Path):
    """Parse fetched bytes into a sing-box rule-set document, dispatching
    on file extension. Returns (doc, stats), where stats reports anything
    that would be dropped at merge time. Raises ValueError for an
    unrecognised extension."""
    suffix = Path(source_url.split("?", 1)[0]).suffix.lower()

    if suffix == ".json":
        try:
            doc = json.loads(content.decode("utf-8"))
        except json.JSONDecodeError as e:
            raise ValueError(f"malformed JSON: {e}") from e
        return doc, _json_ruleset_stats(doc)
    if suffix == ".conf":
        return convert_conf_to_ruleset(content.decode("utf-8"))
    if suffix in (".yaml", ".yml"):
        return convert_yaml_to_ruleset(content.decode("utf-8"))
    if suffix == ".srs":
        doc = _decompile_srs(sing_box_bin, content, tmp_dir)
        return doc, _json_ruleset_stats(doc)
    raise ValueError(f"unsupported source format '{suffix or '(none)'}'")
