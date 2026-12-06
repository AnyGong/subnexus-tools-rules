"""Pull raw subscription text over the network and cache it to disk.

Reads config/subscriptions.json, drops entries that shouldn't be pulled
right now, fetches the rest concurrently with retries and an optional TTL
cache, and falls back to the last good cached copy when every live attempt
fails. Output is the *raw* subscription text -- parsing and conversion
happen downstream.

config/subscriptions.json
-------------------------
    {"subscribe": [
        {"name": "MyProvider",
         "url": "https://...",
         "enable": true,
         "expir_date": "2026-12-31"},
        ...
     ]}

  enable       optional bool, default true. An explicitly false entry is
               still loaded (so it shows up in validation) but never
               pulled -- filter_active_subscriptions() drops it.
  expir_date   optional ISO date/datetime. Dropped before fetching once
               that instant has passed in UTC+8. A naive value is assumed
               to already be UTC+8. Omit for a non-expiring subscription.

  Per-subscription invalid/informational-node matching now lives in
  config/settings.json's "invalid_proxy_node" object, keyed by this
  entry's own "name" (or the reserved "subscribe" key for entries that
  apply to every subscription) -- see proxy/naming.py's
  load_invalid_proxy_node_patterns().

Output layout
-------------
    <subs-dir>/<name>.yaml       cached raw subscription text
    <subs-dir>/<name>.yaml.url   the url that cache was fetched from,
                                 so a changed url invalidates it

Usage
-----
    python3 -m proxy_tools.subscriptions.fetch [config.json] [-d DIR]
    python3 -m proxy_tools.cli subscribe [...]

Environment variables:
  FORCE_REFRESH    1/true/yes -- bypass the local TTL cache for this run.
  GITHUB_ACTIONS   set by GitHub Actions; the TTL cache is never consulted
                   when present.
"""
from __future__ import annotations

import argparse
import gzip
import json
import os
import random
import re
import sys
import time
import urllib.request
import zlib
import datetime as dt
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from ..paths import SUBSCRIPTIONS_CACHE_DIR, SUBSCRIPTIONS_CONFIG

from ..config_validate import validate_all_configs
from ..console import log, Level
from ..file_io import atomic_write_text

# ---------------------------------------------------------------------------
# Fetch tuning
# ---------------------------------------------------------------------------

USER_AGENT = "mihomo.party/v2.0.0 (clash.meta)"
FETCH_RETRIES = 2
FETCH_RETRY_DELAY = 2.0
FETCH_TIMEOUT = 20
FETCH_CONCURRENCY = 8
FETCH_CACHE_TTL_MINUTES = 10  # 0 = disable local TTL cache
FETCH_CACHE_TTL_SECONDS = FETCH_CACHE_TTL_MINUTES * 60

FORCE_REFRESH = os.environ.get("FORCE_REFRESH", "").strip().lower() in ("1", "true", "yes")

# Cache file -> url of every subscription this process fetched live. A later stage of the same run (the proxy stage
# after the subscribe stage) reuses that copy, whatever the TTL or FORCE_REFRESH say, and it still counts as live:
# the run did fetch it. Only a live fetch is recorded, never a cache hit or a fallback.
_FETCHED_LIVE: dict[str, str] = {}

# Timezone "expir_date" values -- and the pull time they're compared
# against -- are interpreted in. A naive value is assumed to be in it.
TZ_UTC8 = dt.timezone(dt.timedelta(hours=8), name="UTC+8")

# ---------------------------------------------------------------------------
# Config loading
# ---------------------------------------------------------------------------

_UNSAFE_FILENAME_CHARS = re.compile(r'[\\/:*?"<>|]+')


def cache_filename_stem(name: str) -> str:
    """Turn an entry's `name` into a safe cache-file stem.

    The cache path is the one place `name` reaches the filesystem without
    passing through an output sanitizer, so a path separator or a bare
    "."/".." could otherwise escape subs_dir. Unsafe characters become
    '-'; everything else (including non-ASCII) is kept, so two raw names
    can in principle still collide on one stem -- the same accepted
    tradeoff rules/rules_file.py's slugify_filename() makes."""
    cleaned = _UNSAFE_FILENAME_CHARS.sub("-", name).strip().strip(".")
    return cleaned or "unnamed"


def load_config(path: Path) -> list[dict[str, str]]:
    """Load the subscriptions config, returning its validated "subscribe"
    list. A missing/unparseable file, or one that isn't a JSON object at
    its top level, is a hard failure; individual malformed entries are
    dropped with a warning.

    Validates structure only -- disabled/expired entries are dropped
    separately by filter_active_subscriptions(), so callers can report
    "malformed" and "intentionally inactive" distinctly."""
    if not path.exists():
        raise RuntimeError(f"{path} does not exist.")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise RuntimeError(f"could not parse {path} as JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise RuntimeError(f"{path} does not contain a JSON object at its top level")

    raw_subs = data.get("subscribe", [])
    if not isinstance(raw_subs, list):
        raise RuntimeError(f"{path}'s 'subscribe' key must be a JSON array")

    subs = []
    for i, entry in enumerate(raw_subs):
        if not isinstance(entry, dict):
            log(f"{path}: dropping non-object 'subscribe' entry at index {i}",
                level=Level.WARNING)
            continue
        name, url = entry.get("name"), entry.get("url")
        if not isinstance(name, str) or not name.strip():
            log(f"{path}: dropping 'subscribe' entry at index {i} with a missing/empty 'name'",
                level=Level.WARNING)
            continue
        if not isinstance(url, str) or not url.strip():
            log(f"{path}: dropping 'subscribe' entry '{name}' with a missing/empty 'url'",
                level=Level.WARNING)
            continue

        # Normalized once here rather than on every filtering call.
        # Invalid values fail *open* (enabled, non-expiring) with a
        # warning -- a typo shouldn't silently retire a subscription.
        enable = entry.get("enable", True)
        if not isinstance(enable, bool):
            log(f"{path}: subscribe entry '{name}' has a non-boolean 'enable' "
                f"({enable!r}); treating as enabled", level=Level.WARNING)
            enable = True
        entry["enable"] = enable

        expir_raw = entry.get("expir_date")
        expir_dt = None
        if expir_raw is not None:
            if not isinstance(expir_raw, str) or not expir_raw.strip():
                log(f"{path}: subscribe entry '{name}' has an invalid 'expir_date' "
                    f"({expir_raw!r}); ignoring expiration", level=Level.WARNING)
            else:
                try:
                    expir_dt = dt.datetime.fromisoformat(expir_raw.strip())
                except ValueError:
                    log(f"{path}: subscribe entry '{name}' has an unparseable 'expir_date' "
                        f"({expir_raw!r}); ignoring expiration", level=Level.WARNING)
                else:
                    if expir_dt.tzinfo is None:
                        expir_dt = expir_dt.replace(tzinfo=TZ_UTC8)
        entry["_expir_dt"] = expir_dt

        subs.append(entry)

    if not subs:
        log(f"no usable 'subscribe' entries found in {path}", level=Level.WARNING)
    return subs


def filter_active_subscriptions(subs: list[dict[str, str]]) -> list[dict[str, str]]:
    """Drop entries that shouldn't be pulled on this run:

      - 'enable' is (explicitly) false, or
      - 'expir_date' is earlier than the current time in UTC+8.

    Each drop is logged as a WARNING. Callers should fetch only the
    returned list, not the one passed in.
    """
    now = dt.datetime.now(TZ_UTC8)
    active = []
    for entry in subs:
        name = entry["name"]

        if not entry.get("enable", True):
            log(f"[{name}] subscription disabled ('enable': false); skipping pull",
                level=Level.WARNING)
            continue

        expir_dt = entry.get("_expir_dt")
        if expir_dt is not None and expir_dt < now:
            log(f"[{name}] subscription expired (expir_date={entry.get('expir_date')!r}, "
                f"now={now.isoformat()}); skipping pull", level=Level.WARNING)
            continue

        active.append(entry)

    log(f"{len(active)}/{len(subs)} subscription(s) remaining after "
        f"enable/expiration filtering", level=Level.NOTE)
    return active


# ---------------------------------------------------------------------------
# One download attempt (standard library only: the app bundles no third-party HTTP client)
# ---------------------------------------------------------------------------

def _decode_body(body: bytes, headers) -> str:
    """Undo a content-encoding the server applied anyway, then decode with the response charset or UTF-8."""
    encoding = (headers.get("Content-Encoding") or "").strip().lower()
    if encoding in ("gzip", "x-gzip"):
        body = gzip.decompress(body)
    elif encoding == "deflate":
        try:
            body = zlib.decompress(body)
        except zlib.error:
            body = zlib.decompress(body, -zlib.MAX_WBITS)
    charset = headers.get_content_charset() or "utf-8"
    try:
        return body.decode(charset, errors="replace")
    except LookupError:
        return body.decode("utf-8", errors="replace")


def _download_subscription(url: str, user_agent: str) -> str:
    """Single network attempt, no retry/caching logic. Raises on failure (an HTTP error status raises
    urllib.error.HTTPError)."""
    request = urllib.request.Request(url, headers={"User-Agent": user_agent})
    with urllib.request.urlopen(request, timeout=FETCH_TIMEOUT) as resp:
        return _decode_body(resp.read(), resp.headers)


def _running_in_ci() -> bool:
    """True under GitHub Actions."""
    return os.environ.get("GITHUB_ACTIONS", "").strip().lower() == "true"


def _cache_age_str(cache_path: Path) -> str:
    """Human-readable age of a cached file, for log messages."""
    try:
        age = dt.datetime.now() - dt.datetime.fromtimestamp(cache_path.stat().st_mtime)
    except OSError:
        return "unknown age"
    secs = int(age.total_seconds())
    if secs < 3600:
        return f"{secs // 60} min old"
    if secs < 86400:
        return f"{secs // 3600} h old"
    return f"{secs // 86400} d old"


# The cache file is keyed by name alone, so it can't tell "same
# subscription" from "same name, different url". This sidecar records
# which url actually produced the cache's current content.
def _cache_url_sidecar_path(cache_stem: str, subs_dir: Path) -> Path:
    return subs_dir / f"{cache_stem}.yaml.url"


def _read_cached_subscription_url(cache_stem: str, subs_dir: Path) -> str | None:
    """The url the cache's current content came from, per its sidecar, or
    None if the sidecar is missing/unreadable."""
    try:
        text = _cache_url_sidecar_path(cache_stem, subs_dir).read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return text or None


def _write_cached_subscription_url(cache_stem: str, subs_dir: Path, url: str) -> None:
    """Record which url produced the just-written cache content."""
    atomic_write_text(_cache_url_sidecar_path(cache_stem, subs_dir), url)


def fetch_subscription_text(entry: dict[str, str], subs_dir: Path,
                            user_agent: str) -> tuple[str, bool]:
    """Fetch the raw subscription text over the network.

    Returns (text, from_cache). On success the text is saved to
    subs_dir/<name>.yaml and its url recorded to the sidecar.

    A subscription this process already fetched live is not fetched again: its copy is returned as live (see
    _FETCHED_LIVE).

    Local-dev TTL cache (FETCH_CACHE_TTL_MINUTES): a cached copy younger
    than the TTL is returned with no network call. Skipped when:
      - cache_ttl is 0 (the default), or
      - FORCE_REFRESH is set, or
      - running under GitHub Actions, or
      - the cache's url sidecar confirms this cache was fetched from a
        different url than entry["url"].

    If every retry fails, falls back to the most recent cached copy.
    Only raises when the live fetch fails AND no usable cache exists.

    Callers should pass only entries that already passed
    filter_active_subscriptions(); 'enable'/'expir_date' aren't
    re-checked here.
    """
    name, url = entry["name"], entry["url"]
    cache_stem = cache_filename_stem(name)
    cache_path = subs_dir / f"{cache_stem}.yaml"
    last_exc = None

    if _FETCHED_LIVE.get(str(cache_path)) == url and cache_path.exists():
        log(f"[{name}] already fetched live in this run; reusing that copy", level=Level.NOTE)
        return cache_path.read_text(encoding="utf-8-sig"), False

    if (FETCH_CACHE_TTL_SECONDS > 0 and not FORCE_REFRESH
            and not _running_in_ci() and cache_path.exists()):
        cached_url = _read_cached_subscription_url(cache_stem, subs_dir)
        if cached_url is not None and cached_url != url:
            log(f"[{name}] cached copy was fetched from a different url ({cached_url!r}) "
                f"than the one now configured ({url!r}); fetching live",
                level=Level.NOTE)
        else:
            try:
                age_secs = time.time() - cache_path.stat().st_mtime
            except OSError:
                age_secs = None
            if age_secs is not None and age_secs < FETCH_CACHE_TTL_SECONDS:
                age = _cache_age_str(cache_path)
                log(f"[{name}] cache is {age} (ttl {FETCH_CACHE_TTL_MINUTES}m); "
                    f"reusing without a network fetch", level=Level.NOTE)
                return cache_path.read_text(encoding="utf-8-sig"), True

    for attempt in range(1, FETCH_RETRIES + 1):
        try:
            log(f"[{name}] fetching {url} (attempt {attempt}/{FETCH_RETRIES}, "
                f"User-Agent: {user_agent})")
            text = _download_subscription(url, user_agent)
            subs_dir.mkdir(parents=True, exist_ok=True)
            atomic_write_text(cache_path, text)
            _write_cached_subscription_url(cache_stem, subs_dir, url)
            _FETCHED_LIVE[str(cache_path)] = url
            log(f"[{name}] saved raw subscription to {cache_path}", level=Level.SUCCESS)
            return text, False
        except Exception as exc:
            last_exc = exc
            log(f"[{name}] fetch attempt {attempt}/{FETCH_RETRIES} failed: {exc}",
                level=Level.WARNING)
            if attempt < FETCH_RETRIES:
                # Linear backoff + jitter, so concurrent workers retrying
                # a flaky upstream don't wake in lockstep.
                delay = FETCH_RETRY_DELAY * attempt
                delay += random.uniform(0, FETCH_RETRY_DELAY * 0.5)
                time.sleep(delay)

    # Retries exhausted -- fall back to the last good cache, unless the
    # sidecar says it came from a different, no-longer-configured url.
    if cache_path.exists():
        cached_url = _read_cached_subscription_url(cache_stem, subs_dir)
        if cached_url is not None and cached_url != url:
            raise RuntimeError(
                f"live fetch of {url!r} failed ({last_exc}) and the only cache on disk "
                f"({cache_path}) was fetched from a different url ({cached_url!r})"
            ) from last_exc
        age = _cache_age_str(cache_path)
        log(f"[{name}] live fetch failed ({last_exc}); using cached copy from "
            f"{cache_path} ({age})", level=Level.WARNING)
        return cache_path.read_text(encoding="utf-8-sig"), True

    raise RuntimeError(
        f"live fetch failed and no cached copy exists at {cache_path}"
    ) from last_exc


# ---------------------------------------------------------------------------
# Concurrent fetch
# ---------------------------------------------------------------------------

def fetch_all_subscriptions(subs: list[dict[str, str]], subs_dir: Path,
                            user_agent: str = USER_AGENT
                            ) -> tuple[dict[str, str], dict[str, str]]:
    """Fetch every subscription in `subs` concurrently (up to
    FETCH_CONCURRENCY at a time). `subs` must already be the *active*
    list -- this fetches unconditionally.

    Returns (texts, summary):
      texts   -- {subscription name: raw fetched/cached text}, present
                 only for subscriptions that succeeded (live or cached).
      summary -- {subscription name: "live" | "cached" | "failed"}.
    """
    texts: dict[str, str] = {}
    summary: dict[str, str] = {}

    with ThreadPoolExecutor(max_workers=max(1, min(FETCH_CONCURRENCY, len(subs) or 1))) as pool:
        future_to_entry = {
            pool.submit(fetch_subscription_text, entry, subs_dir, user_agent): entry
            for entry in subs
        }
        for future in as_completed(future_to_entry):
            entry = future_to_entry[future]
            name = entry["name"]
            try:
                text, from_cache = future.result()
                texts[name] = text
                summary[name] = "cached" if from_cache else "live"
            except Exception as exc:
                log(f"could not load subscription '{name}': {exc}", level=Level.ERROR)
                summary[name] = "failed"

    return texts, summary


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def main(argv=None) -> int:
    """`subscribe` in `cli.py` forwards its own argv here so this runs
    in-process rather than as a subprocess."""
    parser = argparse.ArgumentParser(
        description="Fetch every configured subscription and cache the raw text.")
    parser.add_argument("config", nargs="?", default=str(SUBSCRIPTIONS_CONFIG),
                        help=f"default: {SUBSCRIPTIONS_CONFIG}")
    parser.add_argument("-d", "--subs-dir", default=str(SUBSCRIPTIONS_CACHE_DIR),
                        help=f"where to cache raw subscription text "
                             f"(default: {SUBSCRIPTIONS_CACHE_DIR})")
    args = parser.parse_args(argv)

    config_path = Path(args.config)
    subs_dir = Path(args.subs_dir)

    validate_all_configs(subscriptions_path=config_path)

    try:
        subs = load_config(config_path)
    except RuntimeError as exc:
        log(str(exc), level=Level.ERROR)
        return 1

    if not subs:
        return 1

    subs = filter_active_subscriptions(subs)
    if not subs:
        log("no subscription is both enabled and unexpired -- nothing to fetch",
            level=Level.ERROR)
        return 1

    log(f"fetching {len(subs)} subscription(s) (up to {FETCH_CONCURRENCY} concurrent)")
    _texts, summary = fetch_all_subscriptions(subs, subs_dir)

    status_line = ", ".join(f"{name}={status}" for name, status in summary.items())
    log(f"subscription fetch summary: {status_line or 'none'}")
    failed = sum(1 for s in summary.values() if s == "failed")
    if failed:
        log(f"{failed} subscription(s) failed with no cache available", level=Level.ERROR)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())