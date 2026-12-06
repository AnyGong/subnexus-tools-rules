"""Turn a merged proxy list into generated/proxy/singbox.json and
generated/proxy/surge.conf.

The converters in ../converters/ are pure (one proxy dict -> one
outbound/line); everything around them is split across this module and its siblings:
    naming.py          node naming, the two name-matching mechanisms,
                        and the build_outbounds()/build_proxy_lines()
                        batch orchestration that applies them
    region_groups.py    region grouping (regions.json)
    latest_update.py    the LatestUpdate node
    groups.py           special groups
    plan.py             the format-neutral middle both writers share:
                        region/special/fixed groups + the display pass

This module keeps only write_singbox()/write_surge()/main().

Config read
-----------
    config/settings.json
        "invalid_proxy_node"    see naming.load_invalid_proxy_node_patterns();
                                its "subscribe" key's matches become the
                                fixed "Subscribe" policy group (first among
                                policy groups), every other key's matches
                                become the fixed "Invalid" policy group
                                (last among policy groups) -- see
                                plan.fixed_matched_group().
        "special_groups"        see groups.load_special_groups()
        "region_group"          regex matched against regions.json's codes
                                (e.g. "HK|JP|TW") -- which regions get a
                                STANDALONE group. Empty/missing = none.
                                regions.json is loaded and matched either
                                way, so special_groups' "source": "proxy"
                                patterns are unaffected by it.
    config/regions.json
        {"CODE": {"name", "emoji", "regex", "icon"}} -- see region_groups.load_regions().

Standalone usage
----------------
    python3 -m proxy_tools.proxy.outputs [input.yaml] [-r regions.json]
        [-s settings.json]
        [--singbox-out singbox.json] [--surge-out surge.conf]
        [--latest-update-state latest_update.txt]
        [--fetched-fresh-content | --no-fetched-fresh-content]
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Callable

from ..console import log, Level
from ..converters.clash import parse_clash_yaml
from ..file_io import atomic_write_text
from ..paths import (LATEST_UPDATE_STATE, PROXY_SINGBOX_OUTPUT, PROXY_SURGE_OUTPUT,
                     REGIONS_CONFIG, SETTINGS_CONFIG)
from . import groups as special_groups
from .latest_update import resolve_latest_update, save_latest_update_state
from .naming import (INVALID_GROUP_NAME, SUBSCRIBE_GROUP_NAME, build_outbounds,
                     build_proxy_lines, direct_singbox_outbound, direct_surge_line,
                     load_invalid_proxy_node_patterns)
from .plan import plan_groups, render_groups
from .region_groups import (build_singbox_region_groups, build_surge_region_groups,
                            combine_surge_sections, load_region_group, load_regions,
                            names_matching_no_region)


# ===========================================================================
# File output
# ===========================================================================

def _region_line_name(line: str) -> str:
    return line.split(" = ", 1)[0]


def write_singbox(proxies: list[dict[str, Any]], regions: dict[str, dict[str, Any]],
                  invalid_proxy_node_patterns: dict[str, list[re.Pattern[str]]],
                  special_groups_config: dict[str, Any],
                  output_path: Path, *, latest_update: str,
                  region_group: str | None = None) -> list[str]:
    """Build sing-box outbounds + region selectors + special groups + the
    LatestUpdate node, and write the result to `output_path`. Returns the
    node names as matched (before the flag-stripping display pass), which
    the mihomo output resolves its own special groups against.

    `region_group` (settings.json's regex over regions.json codes) only
    controls which standalone per-region selectors are emitted; None/empty
    emits none. `grouped_by_region` is always computed, so "source":
    "proxy" patterns behave the same either way.

    All matching runs on the original node names; country flag emojis are
    stripped only in the final display pass (see plan.plan_groups())."""
    outbounds, subscribe_tags, invalid_tags = build_outbounds(
        proxies, invalid_proxy_node_patterns)
    node_names = [ob["tag"] for ob in outbounds]
    matched_node_names = node_names

    plan = plan_groups(
        node_names, regions, region_group, special_groups_config,
        latest_update=latest_update, subscribe_tags=subscribe_tags, invalid_tags=invalid_tags,
        build_region_groups=build_singbox_region_groups,
        region_name_of=lambda group: group["tag"], region_noun="selector")
    show = plan.show
    for ob in outbounds:
        ob["tag"] = show(ob["tag"])
    region_groups = plan.region_native
    for group in region_groups:
        group["tag"] = show(group["tag"])
        group["outbounds"] = [show(m) for m in group["outbounds"]]
    rendered = render_groups(plan, special_groups.special_groups_to_singbox_outbounds)

    # "Subscribe" first (ahead of every other policy group), then the
    # configured special groups (one of them is usually the hand-picked
    # main entry point), region selectors, "Invalid" last among policy
    # groups, then nodes, and LatestUpdate last of all.
    latest_update_outbound = direct_singbox_outbound(plan.latest_update_tag)
    combined = (rendered.subscribe + rendered.special + region_groups + rendered.invalid
                + outbounds + [latest_update_outbound])

    atomic_write_text(output_path, json.dumps(combined, ensure_ascii=False, indent=2))
    log(f"wrote {len(combined)} outbound(s) ({len(rendered.subscribe)} '{SUBSCRIBE_GROUP_NAME}' + "
        f"{len(rendered.special)} special group(s) + {len(region_groups)} region selector(s) + "
        f"{len(rendered.invalid)} '{INVALID_GROUP_NAME}' + {len(rendered.node_names)} node(s) + 1 "
        f"LatestUpdate node) to {output_path}", level=Level.SUCCESS)
    return matched_node_names


def matched_node_names(proxies: list[dict[str, Any]],
                       invalid_proxy_node_patterns: dict[str, list[re.Pattern[str]]]) -> list[str]:
    """The node names write_singbox() returns -- as matched, before the
    flag-stripping display pass -- computed without writing any sing-box
    output. mihomo resolves its special groups against this pool, so a run
    that builds mihomo without singbox takes it from here; it is the same
    list either way."""
    outbounds, _subscribe_tags, _invalid_tags = build_outbounds(
        proxies, invalid_proxy_node_patterns)
    return [ob["tag"] for ob in outbounds]


def unmatched_region_nodes(proxies: list[dict[str, Any]], regions: dict[str, dict[str, Any]],
                           invalid_proxy_node_patterns: dict[str, list[re.Pattern[str]]]) -> list[str]:
    """The names, as region grouping matches them, of the real nodes no region in
    `regions` matches. The subscription-info and invalid nodes are left out: they
    are bare direct entries that belong to the two fixed policy groups, never to
    a region."""
    outbounds, subscribe_tags, invalid_tags = build_outbounds(proxies, invalid_proxy_node_patterns)
    fixed = set(subscribe_tags) | set(invalid_tags)
    return names_matching_no_region([ob["tag"] for ob in outbounds if ob["tag"] not in fixed], regions)


def _rename_line(line: str, show: Callable[[str], str]) -> str:
    name, sep, rest = line.partition(" = ")
    return f"{show(name)}{sep}{rest}"


def _rename_region_line(line: str, show: Callable[[str], str]) -> str:
    # "<label> = select, member, member, ..." -- sanitize_name() keeps
    # ", " out of node names, so splitting the member list is safe.
    label, _, rest = line.partition(" = ")
    kind, _, members = rest.partition(", ")
    return f"{show(label)} = {kind}, " + ", ".join(show(m) for m in members.split(", "))


def write_surge(proxies: list[dict[str, Any]], regions: dict[str, dict[str, Any]],
                invalid_proxy_node_patterns: dict[str, list[re.Pattern[str]]],
                special_groups_config: dict[str, Any],
                output_path: Path, *, latest_update: str,
                region_group: str | None = None) -> None:
    """Build Surge [Proxy] lines + region policy groups + special groups +
    the LatestUpdate line, and write the result to `output_path`.

    `region_group` (settings.json's regex over regions.json codes) only
    controls which standalone per-region policy groups are emitted;
    None/empty emits none. `grouped_by_region` is always computed, so
    "source": "proxy" patterns behave the same either way.

    All matching runs on the original node names; country flag emojis are
    stripped only in the final display pass (see plan.plan_groups())."""
    lines, subscribe_tags, invalid_tags = build_proxy_lines(proxies, invalid_proxy_node_patterns)
    node_names = [_region_line_name(line) for line in lines]

    plan = plan_groups(
        node_names, regions, region_group, special_groups_config,
        latest_update=latest_update, subscribe_tags=subscribe_tags, invalid_tags=invalid_tags,
        build_region_groups=build_surge_region_groups,
        region_name_of=_region_line_name, region_noun="policy group")
    show = plan.show
    lines = [_rename_line(line, show) for line in lines]
    region_lines = [_rename_region_line(line, show) for line in plan.region_native]
    rendered = render_groups(plan, special_groups.special_groups_to_surge_lines)

    # Appended after region grouping is computed from the real nodes only,
    # so an overly broad region regex can never sweep it into a group.
    lines_with_latest_update = lines + [direct_surge_line(plan.latest_update_tag)]
    # "Subscribe" first among policy groups, "Invalid" last -- see
    # write_singbox()'s equivalent combined-ordering comment.
    policy_group_lines = rendered.subscribe + rendered.special + region_lines + rendered.invalid
    content = combine_surge_sections(lines_with_latest_update, policy_group_lines)

    atomic_write_text(output_path, content)
    log(f"wrote {len(rendered.subscribe)} '{SUBSCRIBE_GROUP_NAME}' + {len(rendered.special)} special "
        f"group(s) + {len(region_lines)} region group(s) + {len(rendered.invalid)} "
        f"'{INVALID_GROUP_NAME}' + {len(lines)} proxy line(s) (incl. 1 LatestUpdate line) to "
        f"{output_path}", level=Level.SUCCESS)


# ---------------------------------------------------------------------------
# CLI entry point (standalone debugging against a single subscription
# file). The pipeline calls write_singbox()/write_surge() directly.
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Convert a single Clash-format proxy subscription into "
                    "sing-box outbounds + Surge [Proxy] lines, with region "
                    "grouping and 'invalid_proxy_node' matching.")
    parser.add_argument("input", nargs="?", default="proxies.yaml",
                        help="a Clash YAML/JSON subscription file (default: proxies.yaml)")
    parser.add_argument("-r", "--regions", default=str(REGIONS_CONFIG),
                        help=f"default: {REGIONS_CONFIG} (a missing file is not an error)")
    parser.add_argument("-s", "--settings", default=str(SETTINGS_CONFIG),
                        help=f"default: {SETTINGS_CONFIG} (a missing file is not an error)")
    parser.add_argument("--singbox-out", default=str(PROXY_SINGBOX_OUTPUT),
                        help=f"default: {PROXY_SINGBOX_OUTPUT}")
    parser.add_argument("--surge-out", default=str(PROXY_SURGE_OUTPUT),
                        help=f"default: {PROXY_SURGE_OUTPUT}")
    parser.add_argument("--latest-update-state", default=str(LATEST_UPDATE_STATE),
                        help=f"where the LatestUpdate timestamp persists across runs "
                             f"(default: {LATEST_UPDATE_STATE})")
    parser.add_argument("--fetched-fresh-content", action="store_true", default=True,
                        help="advance the LatestUpdate timestamp to now (default: true, "
                             "since this CLI has no cache of its own)")
    parser.add_argument("--no-fetched-fresh-content", dest="fetched_fresh_content",
                        action="store_false",
                        help="reuse the previously persisted timestamp instead")
    args = parser.parse_args()

    input_path = Path(args.input)
    try:
        text = input_path.read_text(encoding="utf-8")
    except OSError as exc:
        log(f"could not read input file '{input_path}': {exc}", level=Level.WARNING)
        sys.exit(1)

    try:
        proxies = parse_clash_yaml(text)
    except ValueError as exc:
        log(str(exc), level=Level.WARNING)
        sys.exit(1)

    region_group = load_region_group(Path(args.settings))
    try:
        regions = load_regions(Path(args.regions))
    except RuntimeError as exc:
        log(f"{exc} -- continuing without country/region groups", level=Level.ERROR)
        regions = {}

    invalid_proxy_node_patterns = load_invalid_proxy_node_patterns(Path(args.settings))
    special_groups_config = special_groups.load_special_groups(Path(args.settings))

    latest_update_state_path = Path(args.latest_update_state)
    latest_update = resolve_latest_update(
        latest_update_state_path, fetched_fresh_content=args.fetched_fresh_content)

    write_singbox(proxies, regions, invalid_proxy_node_patterns,
                  special_groups_config, Path(args.singbox_out),
                  latest_update=latest_update, region_group=region_group)
    write_surge(proxies, regions, invalid_proxy_node_patterns,
                special_groups_config, Path(args.surge_out),
                latest_update=latest_update, region_group=region_group)

    # Both outputs succeeded, so it's now safe to persist a fresh
    # timestamp -- see resolve_latest_update()'s contract.
    if args.fetched_fresh_content:
        save_latest_update_state(latest_update_state_path, latest_update)


if __name__ == "__main__":
    main()