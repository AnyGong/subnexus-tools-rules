"""The proxy pipeline stage: fetch, merge, convert, write.

    1. FETCH   subscriptions/fetch.py pulls every enabled, unexpired entry
               in config/subscriptions.json, caching raw text under
               generated/subscriptions/.
    2. MERGE   each subscription's proxy list is parsed, tagged with the
               subscription it came from, and concatenated into one list.
               A node that no region in regions.json matches stops the run
               here (require_region_coverage()), before anything is written.
    3. WRITE   outputs.py converts that list, groups the node names, and
               writes singbox.json and surge.conf; mihomo.py writes
               mihomo.yaml (proxy-providers + proxy-groups) from the active
               subscriptions -- this module writes no file of its own but
               dist/build_failure.txt, when the run stops.

4. VERIFY  with --verify-references (the full pipeline passes it), what step 3 wrote is checked against what
               rules.toml and the templates refer to, with the nodes this run actually has: the assemble stage's own
               verification over those files and rules.toml's policy groups, found before the rules stage starts
               (preflight/check.py, verify_proxy_output()). A policy group the subscription cannot supply stops the
               run here, with the reason in dist/build_failure.txt.

`--platform` (see ../platforms.py) limits step 3 to some client formats;
fetch and merge always run, since every format needs the subscriptions.
mihomo groups resolve against the node names sing-box conversion accepts,
so a mihomo-only run derives that list (outputs.matched_node_names())
without writing sing-box output.

Disabled and expired subscriptions are filtered out before the fetch, so
they never reach the merged list. naming.needs_subscription_prefix() only
counts the subscriptions that actually made it in, so filtering down to a
single active subscription drops the "[name]-" prefix exactly as if it had
been the only entry configured.

Usage
-----
    python3 -m proxy_tools.proxy.pipeline [--platform surge,singbox,mihomo]
    python3 -m proxy_tools.cli proxy [--platform ...]
"""
from __future__ import annotations

import argparse
import re
import sys

from ..config_validate import validate_all_configs
from ..console import capture_logs, log, Level, Outcome, Phase, phase, notify_macos
from ..file_io import write_build_failure_file
from ..platforms import (MIHOMO, SINGBOX, SURGE, add_platform_argument, describe,
                         resolve_platforms)
from ..paths import (DIST_DIR, LATEST_UPDATE_STATE, PROXY_MIHOMO_OUTPUT, PROXY_OUT_DIR,
                     PROXY_SINGBOX_OUTPUT, PROXY_SURGE_OUTPUT, REGIONS_CONFIG, SETTINGS_CONFIG,
                     SUBSCRIPTIONS_CACHE_DIR, SUBSCRIPTIONS_CONFIG)
from ..converters.clash import parse_clash_yaml
from ..subscriptions import fetch as subscribe
from . import mihomo as mihomo_output
from . import outputs
from .groups_config import load_special_groups as load_special_groups_config
from .latest_update import resolve_latest_update, save_latest_update_state
from .naming import load_invalid_proxy_node_patterns as load_invalid_patterns, tag_with_subscription
from .region_groups import load_region_group, load_regions as load_regions_config


def fetch_subscriptions() -> tuple[dict[str, str], bool, list[dict]]:
    """Run the fetch stage. Returns ({name: raw text} for every
    subscription fetched live or served from cache, fetched_fresh_content,
    the active subscription entries).
    Exits the process when the config is unusable, when no subscription is
    both enabled and unexpired, or when every fetch fails.

    fetched_fresh_content is True iff at least one subscription's status is
    "live" -- genuinely new content, as opposed to a cache hit or a
    failed-fetch fallback. It is the single input
    resolve_latest_update() needs to decide whether LatestUpdate
    advances to now.
    """
    with phase(Phase.FETCH, label=f"FETCH ({SUBSCRIPTIONS_CONFIG.name})") as p:
        try:
            subs = subscribe.load_config(SUBSCRIPTIONS_CONFIG)
        except RuntimeError as exc:
            log(str(exc), level=Level.FATAL)
            sys.exit(1)

        if not subs:
            log("no usable subscriptions to fetch", level=Level.FATAL)
            sys.exit(1)

        subs = subscribe.filter_active_subscriptions(subs)
        if not subs:
            log("no subscription is both enabled and unexpired -- nothing to fetch",
                level=Level.FATAL)
            sys.exit(1)

        log(f"fetching {len(subs)} subscription(s) "
            f"(up to {subscribe.FETCH_CONCURRENCY} concurrent)")
        texts, summary = subscribe.fetch_all_subscriptions(subs, SUBSCRIPTIONS_CACHE_DIR)

        status_line = ", ".join(f"{name}={status}" for name, status in summary.items())
        log(f"subscription fetch summary: {status_line or 'none'}")

        failed = [name for name, status in summary.items() if status == "failed"]
        if failed:
            log(f"{len(failed)} subscription(s) failed with no cache available: "
                f"{', '.join(failed)}", level=Level.ERROR)

        if not texts:
            log("no subscription produced usable proxy data", level=Level.FATAL)
            sys.exit(1)

        fetched_fresh_content = any(status == "live" for status in summary.values())
        live = sum(1 for status in summary.values() if status == "live")
        cached = sum(1 for status in summary.values() if status == "cached")
        p.summarize(f"{len(texts)}/{len(subs)} subscription(s) usable "
                    f"({live} live, {cached} cached, {len(failed)} failed)")

    return texts, fetched_fresh_content, subs


def merge_proxies(texts: dict[str, str]) -> list[dict]:
    """Parse every subscription's raw text into Clash proxy dicts and
    concatenate them into one list, each proxy tagged with the
    subscription it came from so naming.py can look up that
    subscription's own 'invalid_proxy_node' patterns per node."""
    merged: list[dict] = []
    for name, text in texts.items():
        try:
            proxies = parse_clash_yaml(text)
        except ValueError as exc:
            log(f"[{name}] could not parse subscription, skipping: {exc}",
                level=Level.ERROR)
            continue
        log(f"[{name}] {len(proxies)} proxy node(s) parsed", level=Level.NOTE)
        merged.extend(tag_with_subscription(proxies, name))
    return merged


def load_regions() -> dict[str, dict]:
    """Load regions.json. Always loaded regardless of "region_group" --
    that setting only controls which standalone region groups are
    emitted, not whether names are matched at all (special_groups'
    "source": "proxy" patterns need the matching either way). Region
    grouping is an enhancement on top of the node output, not something
    either output depends on, so a missing/broken file is logged and
    treated as "no regions configured"."""
    try:
        regions = load_regions_config(REGIONS_CONFIG)
    except RuntimeError as exc:
        log(f"{exc} -- continuing without country/region groups", level=Level.ERROR)
        return {}
    log(f"loaded {len(regions)} region(s) from {REGIONS_CONFIG.name}", level=Level.NOTE)
    return regions


def load_region_group_setting() -> str | None:
    """settings.json's "region_group" regex (matched against regions.json
    codes) selecting which regions get a standalone group this run; None
    when it is empty or not set."""
    region_group = load_region_group(SETTINGS_CONFIG)
    if not region_group:
        log(f"'region_group' is empty or not set in {SETTINGS_CONFIG.name} -- skipping "
            f"standalone country/region group(s) (special_groups' 'source': 'proxy' "
            f"patterns still use the underlying region matching)", level=Level.NOTE)
    return region_group


def load_invalid_proxy_node_patterns() -> dict[str, list[re.Pattern[str]]]:
    """settings.json's "invalid_proxy_node" patterns, keyed by "subscribe"
    (informational entries, applies to every node) plus each subscription
    name (invalid nodes from that subscription only)."""
    patterns = load_invalid_patterns(SETTINGS_CONFIG)
    if patterns:
        total = sum(len(p) for p in patterns.values())
        log(f"loaded 'invalid_proxy_node' pattern(s) for {len(patterns)} "
            f"key(s) ({total} pattern(s) total) from {SETTINGS_CONFIG.name}",
            level=Level.NOTE)
    return patterns


def load_special_groups() -> dict:
    """settings.json's "special_groups"."""
    special_groups_config = load_special_groups_config(SETTINGS_CONFIG)
    if special_groups_config:
        log(f"loaded {len(special_groups_config)} 'special_groups' entr(y/ies) from "
            f"{SETTINGS_CONFIG.name}", level=Level.NOTE)
    return special_groups_config


# How many unmatched node names the message lists before saying how many more there are.
UNMATCHED_LISTED = 20


def unmatched_regions_message(unmatched: list[str]) -> str:
    """The prompt a run stops with, also the text of dist/build_failure.txt."""
    shown = unmatched[:UNMATCHED_LISTED]
    lines = [f"build stopped: {len(unmatched)} node(s) match no region in {REGIONS_CONFIG.name}, "
             f"so they cannot be added to any region proxy group:"]
    lines += [f"  - {name}" for name in shown]
    if len(unmatched) > len(shown):
        lines.append(f"  ... and {len(unmatched) - len(shown)} more")
    lines.append(f"The subscription probably added a region {REGIONS_CONFIG.name} has no rule for yet: "
                 f"add it there, or extend an existing region's 'regex' to cover these names, then "
                 f"build again. A node that is only subscription info or is dead belongs in "
                 f"'invalid_proxy_node' in {SETTINGS_CONFIG.name} instead.")
    return "\n".join(lines)


def require_region_coverage(proxies: list[dict], regions: dict[str, dict],
                            invalid_proxy_node_patterns: dict[str, list[re.Pattern[str]]], *,
                            notify: bool = False) -> None:
    """Exits the process, as fetch_subscriptions() does, when a real node matches no region in
    regions.json: it would be left out of every region-based group, which is what a region the
    subscription added before regions.json learned it looks like. Checked before anything is
    written, so a stopped run leaves the previous output as it was. The reason goes to the log
    and to dist/build_failure.txt. Nothing is checked without regions (a missing regions.json
    is allowed, see load_regions())."""
    if not regions:
        return
    # The nodes are converted again by the writers; their per-node diagnostics are reported there.
    with capture_logs():
        unmatched = outputs.unmatched_region_nodes(proxies, regions, invalid_proxy_node_patterns)
    if not unmatched:
        return
    message = unmatched_regions_message(unmatched)
    log(message, level=Level.FATAL)
    write_build_failure_file(DIST_DIR, message)
    if notify:
        notify_macos(Outcome.FAILURE, "proxy failed",
                     f"{len(unmatched)} node(s) match no region in {REGIONS_CONFIG.name}",
                     subtitle=unmatched[0])
    sys.exit(1)


# How many findings the failure message lists before saying how many more there are.
FINDINGS_LISTED = 8


def references_message(findings: list) -> str:
    """The reason a run stops after the proxy stage, also the text of dist/build_failure.txt."""
    shown = findings[:FINDINGS_LISTED]
    lines = [f"build stopped before the rules step: {len(findings)} problem(s) would make the merge fail with "
             f"this subscription's nodes:"]
    lines += [finding.render() for finding in shown]
    if len(findings) > len(shown):
        lines.append(f"... and {len(findings) - len(shown)} more")
    lines.append("Fix them (a region the subscription no longer has, or a policy group rules.toml or the templates "
                 "name that does not exist) and build again; the offline check reproduces them on made-up nodes.")
    return "\n".join(lines)


def verify_references(platforms: tuple[str, ...], *, notify: bool = False) -> None:
    """Exits the process, as require_region_coverage() does, when what was just written to generated/proxy/ would be
    rejected by the assemble stage. Skipped, with a note, when rules.toml is missing or unreadable."""
    # Imported here: preflight imports this package.
    from ..preflight.check import verify_proxy_output
    from ..preflight.inputs import Inputs
    with phase(Phase.MERGE, label="VERIFY (rules.toml and templates)") as p:
        findings = verify_proxy_output(Inputs.from_root(), platforms, PROXY_OUT_DIR)
        if findings is None:
            log("rules.toml is missing or cannot be read -- skipping the reference check (the offline check says why)",
                level=Level.NOTE)
            return
        if not findings:
            p.summarize(f"{describe(platforms)}: every reference resolves")
            return
    message = references_message(findings)
    log(message, level=Level.FATAL)
    write_build_failure_file(DIST_DIR, message)
    if notify:
        notify_macos(Outcome.FAILURE, "proxy failed", f"{len(findings)} reference problem(s) -- the merge would fail",
                     subtitle=findings[0].title)
    sys.exit(1)


def main(argv=None) -> int:
    """Run the proxy stage end to end. Returns 0 on success; a fatal
    condition inside fetch_subscriptions() or require_region_coverage()
    exits the process directly."""
    parser = argparse.ArgumentParser(
        description="Fetch the subscriptions and write generated/proxy/ for the chosen "
                    "client formats.")
    parser.add_argument("--notify", action="store_true",
                        help="fire a macOS notification when the run finishes")
    parser.add_argument("--verify-references", action="store_true",
                        help="after writing, check the output against what rules.toml and the templates refer to "
                             "(what the assemble stage would reject), so a run that goes on to merge stops before "
                             "the rules stage")
    add_platform_argument(parser)
    args = parser.parse_args(argv)
    platforms = resolve_platforms(parser, args)

    log("build started", level=Level.STEP)
    log(f"platforms: {describe(platforms)}", level=Level.INFO)
    validate_all_configs()

    texts, fetched_fresh_content, subscriptions = fetch_subscriptions()

    with phase(Phase.MERGE, label=f"MERGE ({len(texts)} subscription(s))") as p:
        proxies = merge_proxies(texts)
        log(f"{len(proxies)} proxy node(s) merged from {len(texts)} subscription(s)")

        regions = load_regions()
        region_group = load_region_group_setting()
        invalid_proxy_node_patterns = load_invalid_proxy_node_patterns()
        special_groups_config = load_special_groups()
        require_region_coverage(proxies, regions, invalid_proxy_node_patterns, notify=args.notify)
        p.summarize(f"{len(proxies)} node(s) merged; {len(regions)} region(s); "
                    f"{len(special_groups_config)} special group(s)")

    latest_update = resolve_latest_update(
        LATEST_UPDATE_STATE, fetched_fresh_content=fetched_fresh_content)

    written: list[str] = []
    with phase(Phase.WRITE) as p:
        node_names = None
        if SINGBOX in platforms:
            node_names = outputs.write_singbox(proxies, regions, invalid_proxy_node_patterns,
                                               special_groups_config,
                                               PROXY_SINGBOX_OUTPUT, latest_update=latest_update,
                                               region_group=region_group)
            written.append(PROXY_SINGBOX_OUTPUT.name)
        if SURGE in platforms:
            outputs.write_surge(proxies, regions, invalid_proxy_node_patterns,
                                special_groups_config,
                                PROXY_SURGE_OUTPUT, latest_update=latest_update,
                                region_group=region_group)
            written.append(PROXY_SURGE_OUTPUT.name)
        if MIHOMO in platforms:
            if node_names is None:
                node_names = outputs.matched_node_names(proxies, invalid_proxy_node_patterns)
            mihomo_output.write_mihomo(node_names, subscriptions, regions, special_groups_config,
                                       PROXY_MIHOMO_OUTPUT, latest_update=latest_update,
                                       invalid_proxy_node_config=invalid_proxy_node_patterns)
            written.append(PROXY_MIHOMO_OUTPUT.name)

        p.summarize(f"wrote {len(written)} file(s): {', '.join(written) or '(none)'}")

    if args.verify_references:
        verify_references(platforms, notify=args.notify)

    # Every selected output wrote successfully (an exception would have
    # aborted first), so it's now safe to persist a fresh timestamp. A run
    # served entirely from cache leaves the persisted value alone, so it
    # keeps showing the last time something was actually re-fetched.
    if fetched_fresh_content:
        save_latest_update_state(LATEST_UPDATE_STATE, latest_update)

    log("build finished", level=Level.SUCCESS)
    if args.notify:
        notify_macos(Outcome.SUCCESS, "proxy finished",
                     f"{len(proxies)} node(s) -> {', '.join(written)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())