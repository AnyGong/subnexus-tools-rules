"""settings.json's "special_groups": extra selector/urltest groups layered
on top of the per-country ones from regions.json.

Each group pulls its members from already-built sources via "patterns"
(see groups_patterns.py's docstring for the "source" reference) and
renders into sing-box outbounds or Surge [Proxy Group] lines.

Public surface, called from plan.py/outputs.py:
    build_special_groups()                 raw config -> platform-neutral groups
    special_groups_to_singbox_outbounds()  -> sing-box outbounds
    special_groups_to_surge_lines()        -> Surge [Proxy Group] lines

The two supporting modules split out of this one:
    groups_config.py    settings.json loading, "bridge" parsing, and the
                        two per-platform member-list sanity checks
    groups_patterns.py  resolving one group's "patterns" into members,
                        and topologically ordering groups by dependency

Nothing in any of the three calls back into outputs.py -- they only
touch data their caller already computed.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from ..console import log, Level
from ..converters.surge_shared import param_value
from .groups_config import (check_unknown_members,
                            drop_excluded_members, group_enabled_for,
                            parse_bridge, group_display_name)
from .groups_patterns import order_special_groups, resolve_pattern_members

_SPECIAL_GROUP_TYPES: dict[str, dict[str, str]] = {
    "custom": {"singbox": "selector", "surge": "select", "mihomo": "select"},
    "auto": {"singbox": "urltest", "surge": "url-test", "mihomo": "url-test"},
}


def build_special_groups(regions: dict[str, dict[str, Any]],
                         grouped_by_region: dict[str, list[str]],
                         region_group_names: list[str],
                         special_groups_config: dict[str, Any], *,
                         all_node_names: list[str] = (),
                         path: Path | None = None) -> list[dict[str, Any]]:
    """Build "special_groups" into a platform-neutral list of {"name",
    "singbox_type", "surge_type", "mihomo_type", "members", "singbox",
    "surge", "mihomo", "bridge"} dicts, rendered by the two functions
    below and by proxy/mihomo.py. "bridge" is None
    (unrestricted) or a set of the platform(s) the group is restricted to
    -- see parse_bridge().

    Built in dependency order, but returned in settings.json's own key
    order so output layout is unaffected.

    `region_group_names` seeds the pool a `source: "group"` pattern can
    match; each built group is appended to it before the next is
    processed. `all_node_names` is the fixed pool for `source: "node"`.

    A group with no patterns, an unrecognized 'type' (defaults to
    "custom") or zero matched members is skipped with a WARNING rather
    than aborting the rest of the build."""
    path = path or Path("settings.json")
    existing_group_names = list(region_group_names)
    all_node_names = list(all_node_names)
    built_by_name: dict[str, dict[str, Any]] = {}

    build_order = order_special_groups(special_groups_config, path=path)
    for group_name in build_order:
        spec = special_groups_config[group_name]
        if not isinstance(spec, dict):
            log(f"{path}: special_groups['{group_name}'] is not a JSON object; skipping",
                level=Level.WARNING)
            continue

        patterns = spec.get("patterns")
        if not isinstance(patterns, list) or not patterns:
            log(f"{path}: special_groups['{group_name}'] has no usable 'patterns'; skipping",
                level=Level.WARNING)
            continue

        members: list[str] = []
        seen: set[str] = set()
        for i, pattern in enumerate(patterns):
            if not isinstance(pattern, dict):
                log(f"{path}: special_groups['{group_name}'].patterns[{i}] is not a "
                    f"JSON object; skipping this pattern", level=Level.WARNING)
                continue
            for name in resolve_pattern_members(
                    pattern, regions=regions, grouped_by_region=grouped_by_region,
                    existing_group_names=existing_group_names,
                    all_node_names=all_node_names,
                    group_name=group_name, pattern_index=i, path=path):
                if name not in seen:
                    seen.add(name)
                    members.append(name)

        if not members:
            log(f"{path}: special_groups['{group_name}'] matched no nodes/groups across "
                f"all its patterns; skipping (no empty selector emitted)", level=Level.WARNING)
            continue

        type_map = _SPECIAL_GROUP_TYPES.get(spec.get("type"))
        if type_map is None:
            log(f"{path}: special_groups['{group_name}'] has an unrecognized 'type' "
                f"{spec.get('type')!r} (expected 'custom' or 'auto'); "
                f"defaulting to 'custom'", level=Level.WARNING)
            type_map = _SPECIAL_GROUP_TYPES["custom"]

        singbox_native = spec.get("singbox")
        surge_native = spec.get("surge")
        mihomo_native = spec.get("mihomo")
        bridge = parse_bridge(spec, path=path, group_name=group_name)

        # The name this group is actually built/rendered under (see
        # group_display_name()'s docstring): settings.json's raw key,
        # prefixed with "<emoji> " when the spec sets one -- except for
        # the protected "proxy" anchor, which is never prefixed. Appending
        # THIS (not the raw key) to existing_group_names is what keeps a
        # later group's "source": "group" pattern -- and thus its own
        # "members" list -- in agreement with the actual tag/policy name
        # this group renders as.
        final_name = group_display_name(group_name, spec)

        built_by_name[group_name] = {
            "name": final_name,
            "singbox_type": type_map["singbox"],
            "surge_type": type_map["surge"],
            "mihomo_type": type_map["mihomo"],
            "members": members,
            "singbox": singbox_native if isinstance(singbox_native, dict) else {},
            "surge": surge_native if isinstance(surge_native, dict) else {},
            "mihomo": mihomo_native if isinstance(mihomo_native, dict) else {},
            "bridge": bridge,
        }
        existing_group_names.append(final_name)

    return [built_by_name[name] for name in special_groups_config
            if name in built_by_name]


def special_groups_to_singbox_outbounds(built_groups: list[dict[str, Any]], *,
                                        region_group_names: list[str] = (),
                                        all_node_names: list[str] = ()
                                        ) -> list[dict[str, Any]]:
    """Render built groups into sing-box outbounds.

    Only groups whose "bridge" allows "singbox" (None, or a set
    containing it) are emitted; the rest are skipped entirely for this
    platform. Any OTHER group's member reference to one of the skipped
    groups is dropped from that member's own rendering rather than left
    as a dangling outbound tag -- see drop_excluded_members().

    "type" comes from the spec's native "singbox" params when it sets one
    (letting a group pick an outbound kind "custom"/"auto" don't cover),
    else from `g["singbox_type"]`.

    "outbounds": a non-empty native "outbounds" is merged AFTER the
    patterns' own members and deduped, rather than replacing them. A bare
    string is treated as a single-entry list.

    "default": filled only when the type is "selector" and the spec
    didn't set one explicitly (an explicit value always wins, even ""),
    using the first entry of the final merged list so it's always an
    actual member.

    `region_group_names`/`all_node_names` (optional -- pass the same
    values given to build_special_groups()) let this also flag any final
    member that isn't a node, a region selector, or a special group built
    for singbox; see check_unknown_members(). Omit them to skip that
    check (e.g. if a caller only wants the bridge-exclusion behavior)."""
    excluded_names = {g["name"] for g in built_groups if not group_enabled_for(g, "singbox")}
    valid_names = (set(region_group_names) | set(all_node_names)
                   | {g["name"] for g in built_groups if group_enabled_for(g, "singbox")})

    outbounds: list[dict[str, Any]] = []
    for g in built_groups:
        if not group_enabled_for(g, "singbox"):
            continue

        ob = dict(g["singbox"])
        had_default = "default" in ob
        ob.setdefault("type", g["singbox_type"])
        ob["tag"] = g["name"]

        members = drop_excluded_members(g["members"], excluded_names,
                                         group_name=g["name"], platform="singbox")

        native_outbounds = ob.get("outbounds")
        if isinstance(native_outbounds, list):
            extra = native_outbounds
        elif native_outbounds not in (None, "", []):
            extra = [native_outbounds]
        else:
            extra = []
        extra = drop_excluded_members(extra, excluded_names,
                                       group_name=g["name"], platform="singbox")

        if extra:
            merged = list(members)
            seen = set(merged)
            for item in extra:
                if item not in seen:
                    seen.add(item)
                    merged.append(item)
            ob["outbounds"] = merged
        else:
            ob["outbounds"] = members

        if ob["type"] == "selector" and not had_default and ob["outbounds"]:
            ob["default"] = ob["outbounds"][0]

        check_unknown_members(ob["outbounds"], valid_names,
                               group_name=g["name"], platform="singbox")
        outbounds.append(ob)
    return outbounds


# Set to `true` in a group's "surge" params, one of these is appended as
# a bare trailing member rather than "key=true" -- Surge's own syntax for
# including a REJECT pseudo-policy as a group member.
_SURGE_REJECT_FAMILY = ("REJECT", "REJECT-TINYGIF", "REJECT-DROP", "REJECT-NO-DROP")


def _surge_group_line(name: str, gtype: str, members: list[str],
                      native_params: dict[str, Any]) -> str:
    """One Surge [Proxy Group] line: `<name> = <gtype>, member, ...,
    key=value, ..., REJECT-FAMILY-KEY`.

    `gtype` is `native_params["type"]` when set, letting a group pick a
    kind "custom"/"auto" don't cover (e.g. "load-balance").

    At most one REJECT-family key is appended per group; if several are
    true the first wins and the rest are dropped with a WARNING. One set
    to anything but `true` falls through to generic "key=value"."""
    gtype = native_params.get("type") or gtype
    parts = [gtype] + list(members)

    reject_member: str | None = None
    kv_parts: list[str] = []
    for key, value in native_params.items():
        if key == "type" or value is None or value == "":
            continue
        if key in _SURGE_REJECT_FAMILY and value is True:
            if reject_member is None:
                reject_member = key
            else:
                log(f"Surge special group '{name}': both '{reject_member}' and "
                    f"'{key}' are set to true (REJECT family); keeping "
                    f"'{reject_member}' and ignoring '{key}'", level=Level.WARNING)
            continue
        if isinstance(value, bool):
            value = "true" if value else "false"
        kv_parts.append(f"{key}={param_value(value)}")

    parts.extend(kv_parts)
    if reject_member is not None:
        parts.append(reject_member)
    return f"{name} = " + ", ".join(parts)


def special_groups_to_surge_lines(built_groups: list[dict[str, Any]], *,
                                  region_group_names: list[str] = (),
                                  all_node_names: list[str] = ()) -> list[str]:
    """Render built groups into Surge [Proxy Group] lines. Only groups
    whose "bridge" allows "surge" (None, or a set containing it) are
    emitted; a member reference to a group skipped this way is dropped
    from the referencing group's own line -- see
    special_groups_to_singbox_outbounds()'s docstring for the same logic
    on the sing-box side, including what `region_group_names`/
    `all_node_names` are for."""
    excluded_names = {g["name"] for g in built_groups if not group_enabled_for(g, "surge")}
    valid_names = (set(region_group_names) | set(all_node_names)
                   | {g["name"] for g in built_groups if group_enabled_for(g, "surge")})
    lines: list[str] = []
    for g in built_groups:
        if not group_enabled_for(g, "surge"):
            continue
        members = drop_excluded_members(g["members"], excluded_names,
                                         group_name=g["name"], platform="surge")
        check_unknown_members(members, valid_names, group_name=g["name"], platform="surge")
        lines.append(_surge_group_line(g["name"], g["surge_type"], members, g["surge"]))
    return lines