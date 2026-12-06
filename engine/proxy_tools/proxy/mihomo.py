"""generated/proxy/mihomo.yaml: `proxy-providers` built from the active
subscriptions and one-line `proxy-groups` built from settings.json's
"special_groups" (each group's "mihomo" object holds native mihomo params),
plus the two fixed "Subscribe"/"Invalid" groups (see
build_fixed_filter_groups()) built from settings.json's "invalid_proxy_node".

Nodes reach mihomo through the providers, so node names can't be listed
in a group's `proxies` -- the one exception being the LatestUpdate tag,
which gets its own hidden group for exactly this reason (see
latest_update_mihomo_group()). Generated `filter` and optional
`exclude-filter` values are declared as YAML anchors, then referenced by
their proxy group.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from ..console import log, Level
from ..converters.common import sanitize_name
from ..file_io import atomic_write_text
from ..subscriptions.fetch import cache_filename_stem
from . import groups as special_groups
from .groups_config import (drop_excluded_members, group_enabled_for,
                            group_display_name)
from .groups_patterns import match_in_pattern_order
from .latest_update import latest_update_node_tag
from .naming import INVALID_GROUP_NAME, SUBSCRIBE_GROUP_NAME, SUBSCRIBE_INFO_KEY
from .region_groups import group_names_by_region

RESERVED_POLICIES = ("REJECT", "DIRECT", "REJECT-DROP")
PROVIDER_PATH = "./proxy_provider/{}.yaml"
NODE_SOURCE_PARAMS = ("use", "include-all", "include-all-proxies", "include-all-providers")
FILTER_FIELDS = (("filter", ""), ("exclude-filter", "_EXCLUDE"))

_YAML_UNSAFE = re.compile(r"""[,\[\]{}#&*!|>'"%@`\n]|: |:$|^[-?:]|^\s|\s$""")
_YAML_WORDS = {"true", "false", "yes", "no", "on", "off", "null", "~", "y", "n"}
_YAML_NUMBER = re.compile(r"^[-+]?(\d[\d_]*)?(\.\d+)?([eE][-+]?\d+)?$")


def yaml_scalar(value: Any, *, flow: bool = False) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    text = str(value)
    if (not text or _YAML_UNSAFE.search(text) or text.lower() in _YAML_WORDS
            or _YAML_NUMBER.match(text) or (flow and "?" in text)):
        return json.dumps(text, ensure_ascii=False)
    return text


def yaml_flow(value: Any) -> str:
    if isinstance(value, dict):
        return "{" + ", ".join(f"{yaml_scalar(k, flow=True)}: {yaml_flow(v)}"
                               for k, v in value.items() if v is not None) + "}"
    if isinstance(value, (list, tuple)):
        return "[" + ", ".join(yaml_flow(v) for v in value) + "]"
    return yaml_scalar(value, flow=True)


def build_provider_lines(subscriptions: list[dict[str, Any]]) -> list[str]:
    needs_prefix = len(subscriptions) > 1
    lines = ["proxy-providers:"]
    for sub in subscriptions:
        name = sub["name"]
        prefix = f"[{sanitize_name(name)}]-" if needs_prefix else ""
        lines += [
            f"  {yaml_scalar(name)}:",
            "    type: http",
            f"    url: {yaml_scalar(sub['url'])}",
            f"    path: {yaml_scalar(PROVIDER_PATH.format(cache_filename_stem(name)))}",
            f"    interval: 3600",
        ]
        if prefix:
            lines += [
                "    override:",
                f"      additional-prefix: '{prefix.replace(chr(39), chr(39) * 2)}'",
            ]
    return lines


def _pattern_filter(pattern: dict[str, Any], regions: dict[str, dict[str, Any]]) -> str | None:
    source, regex = pattern.get("source"), pattern.get("regex")
    if source not in ("proxy", "node") or not isinstance(regex, str) or not regex.strip():
        return None
    try:
        compiled = re.compile(regex)
    except re.error:
        return None

    if source == "proxy":
        codes = match_in_pattern_order(regex, compiled, list(regions))
        base = "|".join(regions[code]["regex"] for code in codes)
    else:
        base = regex
    if not base:
        return None

    include, exclude = (_valid_regex(pattern.get(key)) for key in ("include", "exclude"))
    if not include and not exclude:
        return base
    guards = (f"(?=.*(?:{include}))" if include else "") + (f"(?!.*(?:{exclude}))" if exclude else "")
    return f"^{guards}.*(?:{base})"


def _valid_regex(value: Any) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        re.compile(value)
    except re.error:
        return None
    return value


def build_group_filters(special_groups_config: dict[str, Any],
                        regions: dict[str, dict[str, Any]]) -> dict[str, str]:
    """{group display name: generated filter regex}, built straight from
    the raw config -- ahead of, and independently from,
    build_special_groups(). Keyed by group_display_name(name, spec)
    (the same emoji-prefixed name build_special_groups() bakes into its
    own "name") rather than the raw settings.json key, so
    build_group_lines()'s `name in filters` lookup (where `name` is
    already the built group's final display name) actually hits."""
    filters: dict[str, str] = {}
    for name, spec in special_groups_config.items():
        patterns = spec.get("patterns") if isinstance(spec, dict) else None
        parts: list[str] = []
        for pattern in patterns if isinstance(patterns, list) else []:
            part = _pattern_filter(pattern, regions) if isinstance(pattern, dict) else None
            if part and part not in parts:
                parts.append(part)
        if parts:
            filters[group_display_name(name, spec)] = "|".join(parts)
    return filters


def _anchor_component(name: str) -> str:
    """Return a YAML-anchor-safe spelling of a special-group name."""
    return "".join(ch if ch.isascii() and (ch.isalnum() or ch in "_-")
                   else f"U{ord(ch):04X}" for ch in name)


def _filter_anchor_name(name: str, suffix: str = "") -> str:
    return f"PROXY_GROUP_FILTER_{_anchor_component(name)}{suffix}"


def _has_node_source(attrs: dict[str, Any]) -> bool:
    return any(attrs.get(key) not in (None, False, "", []) for key in NODE_SOURCE_PARAMS)


def _merged_members(group: dict[str, Any], excluded: set[str]) -> tuple[dict[str, Any], list[str]]:
    attrs = dict(group["mihomo"])
    extra = attrs.pop("proxies", None)
    if not isinstance(extra, list):
        extra = [] if extra in (None, "", []) else [extra]
    name = group["name"]
    merged = list(drop_excluded_members(group["members"], excluded, group_name=name, platform="mihomo"))
    seen = set(merged)
    for item in drop_excluded_members(extra, excluded, group_name=name, platform="mihomo"):
        if item not in seen:
            seen.add(item)
            merged.append(item)
    return attrs, merged


def _emitted_group_names(candidates: dict[str, tuple[dict[str, Any], list[str]]]) -> set[str]:
    emitted = set(candidates)
    while True:
        empty = {name for name in emitted
                 if not _has_node_source(candidates[name][0])
                 and not any(m in RESERVED_POLICIES or m in emitted for m in candidates[name][1])}
        if not empty:
            return emitted
        emitted -= empty


def build_group_lines(built_groups: list[dict[str, Any]], *, node_names: list[str],
                      provider_names: list[str], filters: dict[str, str] | None = None
                      ) -> tuple[list[str], list[str]]:
    filters = filters or {}
    excluded = {g["name"] for g in built_groups if not group_enabled_for(g, "mihomo")}
    enabled = [g for g in built_groups if group_enabled_for(g, "mihomo")]
    candidates = {g["name"]: _merged_members(g, excluded) for g in enabled}
    emitted = _emitted_group_names(candidates)
    nodes = set(node_names)

    anchor_lines: list[str] = []
    lines: list[str] = []
    for group in enabled:
        name = group["name"]
        attrs, merged = candidates[name]
        if name not in emitted:
            log(f"special group '{name}' (mihomo): no policy-group member and no node source -- "
                f"skipped; add 'use' or 'include-all-providers' to its 'mihomo' params, "
                f"or exclude it via 'bridge'", level=Level.WARNING)
            continue

        if "filter" not in attrs and name in filters and _has_node_source(attrs):
            attrs["filter"] = filters[name]

        anchor_refs: dict[str, str] = {}
        for field, suffix in FILTER_FIELDS:
            value = attrs.get(field)
            if not isinstance(value, str) or not value:
                continue
            anchor = _filter_anchor_name(name, suffix)
            anchor_lines.append(
                f"  {yaml_scalar(name)}{suffix}: &{anchor} {yaml_flow(value)}")
            anchor_refs[field] = anchor

        proxies, dropped_nodes = [], 0
        for member in merged:
            if member in RESERVED_POLICIES or member in emitted:
                proxies.append(member)
            elif member in nodes:
                dropped_nodes += 1
            else:
                log(f"special group '{name}' (mihomo): member '{member}' is not a special group "
                    f"built for mihomo or a reserved policy ({', '.join(RESERVED_POLICIES)}); dropped",
                    level=Level.WARNING)
        if dropped_nodes and not _has_node_source(attrs):
            log(f"special group '{name}' (mihomo): {dropped_nodes} node member(s) not emitted -- nodes "
                f"come from proxy-providers", level=Level.NOTE)

        use = attrs.get("use")
        use = use if isinstance(use, list) else [use] if use else []
        unknown_use = [p for p in use if p not in provider_names]
        if unknown_use:
            log(f"special group '{name}' (mihomo): 'use' names unknown provider(s) {unknown_use!r}",
                level=Level.WARNING)

        group_type = attrs.pop("type", None) or group["mihomo_type"]
        fields = {"name": name, "type": group_type, **attrs}
        if proxies:
            fields["proxies"] = proxies
        body = ", ".join(
            f"{key}: *{anchor_refs[key]}" if key in anchor_refs else f"{key}: {yaml_flow(value)}"
            for key, value in fields.items() if value is not None)
        lines.append(f"  - {{ {body} }}")
    return anchor_lines, lines


def _combined_filter(patterns: list[re.Pattern[str]]) -> str | None:
    """A single regex string ORing every pattern's source together
    (each wrapped in a non-capturing group), or None if `patterns` is
    empty."""
    if not patterns:
        return None
    return "|".join(f"(?:{p.pattern})" for p in patterns)


def build_fixed_filter_groups(invalid_proxy_node_config: dict[str, list[re.Pattern[str]]] | None,
                              *, latest_update_tag: str | None = None
                              ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """The two fixed policy groups mihomo builds from settings.json's
    "invalid_proxy_node": (subscribe_group, invalid_group), either None
    if that key/its "subscribe"/other entries are absent.

    Unlike sing-box/Surge (which know each matched node's own tag), mihomo
    resolves proxy-providers by regex `filter` rather than an explicit
    member list, so both groups are built as `filter`-only selectors
    spanning every provider -- see the module docstring. The one exception
    is `subscribe_group`'s "members": when `latest_update_tag` is given, it
    is listed there so it becomes that group's first explicit member. For
    that reference to resolve (rather than being dropped as a bare node
    name -- see the module docstring), write_mihomo() also appends a
    hidden LatestUpdate group of its own (see latest_update_mihomo_group())
    at the end of `proxy-groups`."""
    invalid_proxy_node_config = invalid_proxy_node_config or {}

    subscribe_filter = _combined_filter(invalid_proxy_node_config.get(SUBSCRIBE_INFO_KEY) or [])
    subscribe_group = None
    if subscribe_filter:
        subscribe_group = {
            "name": SUBSCRIBE_GROUP_NAME, "mihomo_type": "select",
            "members": [latest_update_tag] if latest_update_tag else [],
            "mihomo": {"filter": subscribe_filter, "include-all-providers": True},
            "bridge": None,
        }

    invalid_patterns = [p for key, patterns in invalid_proxy_node_config.items()
                        if key != SUBSCRIBE_INFO_KEY for p in patterns]
    invalid_filter = _combined_filter(invalid_patterns)
    invalid_group = None
    if invalid_filter:
        invalid_group = {
            "name": INVALID_GROUP_NAME, "mihomo_type": "select", "members": [],
            "mihomo": {"filter": invalid_filter, "include-all-providers": True},
            "bridge": None,
        }

    return subscribe_group, invalid_group


def latest_update_mihomo_group(tag: str) -> dict[str, Any]:
    """A hidden `select` group whose only member is the reserved DIRECT
    policy: `{ name: "<tag>", type: select, proxies: [DIRECT], hidden: true }`.
    Nodes reach mihomo only through providers (see the module docstring),
    so this -- appended at the end of `proxy-groups` by write_mihomo() --
    is how the LatestUpdate tag becomes a real group name that
    "Subscribe" can reference as a member without it being dropped as a
    bare node name."""
    return {
        "name": tag, "mihomo_type": "select", "members": ["DIRECT"],
        "mihomo": {"hidden": True}, "bridge": None,
    }


def write_mihomo(node_names: list[str], subscriptions: list[dict[str, Any]],
                 regions: dict[str, dict[str, Any]], special_groups_config: dict[str, Any],
                 output_path: Path, *, latest_update: str,
                 invalid_proxy_node_config: dict[str, list[re.Pattern[str]]] | None = None
                 ) -> None:
    latest_update_tag = latest_update_node_tag(latest_update)
    all_node_names = node_names + [latest_update_tag]
    built = special_groups.build_special_groups(
        regions, group_names_by_region(node_names, regions), [], special_groups_config,
        all_node_names=all_node_names)

    # "Subscribe" first among policy groups, "Invalid" last, the hidden
    # LatestUpdate group (see latest_update_mihomo_group()) last of all --
    # only when "Subscribe" was actually built, i.e. there's somewhere for
    # it to be referenced -- see build_fixed_filter_groups()'s docstring.
    subscribe_group, invalid_group = build_fixed_filter_groups(
        invalid_proxy_node_config, latest_update_tag=latest_update_tag)
    built = ([subscribe_group] if subscribe_group else []) + built \
            + ([invalid_group] if invalid_group else []) \
            + ([latest_update_mihomo_group(latest_update_tag)] if subscribe_group else [])

    provider_lines = build_provider_lines(subscriptions)
    filter_anchor_lines, group_lines = build_group_lines(
        built, node_names=all_node_names, provider_names=[s["name"] for s in subscriptions],
        filters=build_group_filters(special_groups_config, regions))

    atomic_write_text(
        output_path,
        "\n".join(provider_lines + ["proxy-group-filter-anchors:"] + filter_anchor_lines
                  + ["proxy-groups:"] + group_lines) + "\n")
    log(f"wrote {len(subscriptions)} proxy-provider(s) + {len(group_lines)} proxy-group(s) "
        f"to {output_path}", level=Level.SUCCESS)