"""Command-line surface of the rules repository's task (task.py): the argument parser and the CI detection that picks
its defaults. The app's own rules stage (pipeline.py) has a parser of its own.
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path

from ..paths import ROOT_DIR, SETTINGS_CONFIG
from .cdn import CDN_BASE_URL_DEFAULT
from .fetch_cache import CACHE_TTL_SECONDS, DEFAULT_FETCH_CONCURRENCY, FETCH_TIMEOUT_SECONDS

# GitHub Actions sets this on every run. It picks this run's default cache
# TTL: the workflow gets the normal 1h TTL (matching its hourly schedule), while
# a run anywhere else defaults to 0 so every source is live-refetched rather
# than served from a stale cache someone forgot about. An explicit
# --ttl-seconds always wins either way.
IS_GITHUB_ACTIONS = bool(os.environ.get("GITHUB_ACTIONS"))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Build generated/rules/ from rules/rules.toml and publish it to the rules repository.")
    parser.add_argument("--project-root", type=Path, default=ROOT_DIR)
    parser.add_argument("--rules-file", type=Path, default=None,
                        help="default: <project-root>/rules/rules.toml")
    parser.add_argument("--rules-dir", type=Path, default=None,
                        help="default: <project-root>/generated/rules -- root of all "
                             "rule-set output: singbox/<tag>.srs, surge/<tag>.conf, "
                             "source/<tag>.json and custom/<name>.json, plus the two "
                             "aggregates flat at its root. Published verbatim to the "
                             "rules CDN repo.")
    parser.add_argument("--cache-dir", type=Path, default=None,
                        help="default: <project-root>/.cache/rules")
    parser.add_argument("--bin-dir", type=Path, default=None,
                        help="where to find/install the sing-box & mihomo binaries "
                             "(default: <project-root>/.bin -- not the project root itself, "
                             "where the published mihomo/ rule-set folder would collide "
                             "with the mihomo executable)")
    parser.add_argument("--no-auto-bin", action="store_true",
                        help="resolve sing-box & mihomo from PATH instead of "
                             "downloading and verifying them")
    parser.add_argument("--sing-box-bin", default=None,
                        help="explicit path to a sing-box binary; skips auto-download")
    parser.add_argument("--mihomo-bin", default=None,
                        help="explicit path to a mihomo binary; skips auto-download "
                             "(compiles mihomo/<tag>.mrs)")
    parser.add_argument("--blacklist", action="append", default=[],
                        help="extra glob pattern ('*' = any characters) to drop matching "
                             "entries; repeatable, added on top of BLACKLIST unless "
                             "--no-default-blacklist is given")
    parser.add_argument("--no-default-blacklist", action="store_true",
                        help="apply only --blacklist patterns, not the built-in ones")
    parser.add_argument("--ttl-seconds", type=int, default=None,
                        help=f"source cache TTL. Default: {CACHE_TTL_SECONDS}s under "
                             f"GITHUB_ACTIONS, else 0 -- a local run always live-refetches "
                             f"rather than trusting whatever is already in --cache-dir.")
    parser.add_argument("--timeout", type=int, default=FETCH_TIMEOUT_SECONDS)
    parser.add_argument("--fetch-concurrency", type=int, default=DEFAULT_FETCH_CONCURRENCY,
                        help=f"max sources fetched in parallel per block (default: "
                             f"{DEFAULT_FETCH_CONCURRENCY}); raising it speeds up a large "
                             f"rules.toml but also raises peak memory")
    parser.add_argument("--remote-dir", type=Path, default=None,
                        help="default: <rules-dir>/remote -- where every fetched http(s) "
                             "source's raw bytes are mirrored, at a path derived from its "
                             "original URL. Not to be confused with <rules-dir>/source/, "
                             "which holds the canonical per-tag JSON documents.")
    parser.add_argument("--no-remote-mirror", action="store_true",
                        help="skip writing the remote mirror entirely")
    parser.add_argument("--cdn-base-url", default=CDN_BASE_URL_DEFAULT,
                        help=f"URL prefix the generated configs point remote rule-sets at "
                             f"(default: {CDN_BASE_URL_DEFAULT}). Each tag is appended as "
                             f"'<prefix>/singbox/<tag>.srs' / '<prefix>/surge/<tag>.conf'. "
                             f"The task replaces the ref with the per-run release tag it is about "
                             f"to publish; only the '<owner>/<repo>' part is taken as given.")
    parser.add_argument("--settings-path", type=Path, default=None,
                        help=f"default: {SETTINGS_CONFIG} (a missing file is not an "
                             f"error) -- read for the special groups' names, see "
                             f"proxy/groups_config.resolve_outbound_display_names().")
    return parser
