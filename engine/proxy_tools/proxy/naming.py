"""Node naming and the "invalid_proxy_node" name-matching mechanism,
plus the batch orchestration that applies it while converting a merged
proxy list into sing-box outbounds / Surge lines.

outputs.py calls build_outbounds()/build_proxy_lines() from
write_singbox()/write_surge().

Config read
-----------
    config/settings.json
        "invalid_proxy_node" -- an object of {key: regex-or-list}; see
        load_invalid_proxy_node_patterns(). The reserved key "subscribe"
        identifies provider-supplied *informational* entries ("剩余流量:
        43GB") rather than real proxies -- these feed the fixed "Subscribe"
        policy group. Every other key names a subscribe[] entry and
        identifies genuinely dead/invalid nodes from that subscription --
        these feed the fixed "Invalid" policy group. Either match is
        emitted as a bare direct node (its plain sanitized name, no
        marker prefix); outputs.py is what actually builds the two fixed
        groups and positions them first/last among policy groups.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Callable

from ..console import log, Level
from ..converters import singbox, surge
from ..converters.common import sanitize_name
from ..settings import load_settings_object

# Set by tag_with_subscription() during the merge step; identifies which
# config entry a proxy dict came from. Untagged proxies (e.g. this
# module's own CLI) are never prefixed -- see needs_subscription_prefix().
SUBSCRIPTION_NAME_KEY = "__subscription_name__"


# ===========================================================================
# Name formatting (prefixing + sanitizing)
# ===========================================================================


def tag_with_subscription(proxies: list[dict[str, Any]],
                          subscription_name: str) -> list[dict[str, Any]]:
    """Shallow-copy `proxies`, each tagged with the subscription it came
    from, so format_node_name() can later disambiguate."""
    tagged = []
    for p in proxies:
        q = dict(p)
        q[SUBSCRIPTION_NAME_KEY] = subscription_name
        tagged.append(q)
    return tagged


def needs_subscription_prefix(proxies: list[dict[str, Any]]) -> bool:
    """True when `proxies` spans more than one distinct subscription."""
    names = {p[SUBSCRIPTION_NAME_KEY] for p in proxies if p.get(SUBSCRIPTION_NAME_KEY)}
    return len(names) > 1


def format_node_name(p: dict[str, Any], *, needs_prefix: bool,
                     escape_equals: bool = False) -> str:
    """Final node name for `p`: the sanitized `name`, prefixed
    "[Sub]-name" when needs_prefix is set. Subscribe-info and invalid
    nodes get no marker prefix -- they're told apart by membership in
    the fixed "Subscribe"/"Invalid" policy groups instead (see
    outputs.py)."""
    name = sanitize_name(p.get("name"), escape_equals=escape_equals)
    if needs_prefix:
        subscription_name = p.get(SUBSCRIPTION_NAME_KEY)
        if subscription_name:
            prefix = sanitize_name(subscription_name, escape_equals=escape_equals)
            name = f"[{prefix}]-{name}"
    return name


# --- Shared regex-list loading, used by both matching mechanisms below ---

def _coerce_pattern_strings(raw: Any) -> list[Any]:
    """Normalize a single regex string or list of them into a list; None
    becomes []. Elements are validated later, by _compile_patterns()."""
    if raw is None:
        return []
    return raw if isinstance(raw, list) else [raw]


def _compile_patterns(raw_patterns: list[Any], *, path: Path,
                      prop: str) -> list[re.Pattern[str]]:
    """Compile each entry as a regex; a non-string or unparseable entry is
    logged as a WARNING and skipped rather than aborting the build."""
    patterns: list[re.Pattern[str]] = []
    for pat in raw_patterns:
        if not isinstance(pat, str) or not pat.strip():
            log(f"{path}: '{prop}' entry {pat!r} is not a non-empty "
                f"string; skipping", level=Level.WARNING)
            continue
        try:
            patterns.append(re.compile(pat))
        except re.error as exc:
            log(f"{path}: '{prop}' pattern {pat!r} is not a valid "
                f"regex: {exc}; skipping", level=Level.WARNING)
    return patterns


# ===========================================================================
# Invalid-proxy-node matching ("invalid_proxy_node")
# ===========================================================================

# The reserved key identifying provider-supplied informational entries
# ("剩余流量: 43GB") rather than real proxies.
# Matches feed the fixed
# "Subscribe" policy group (see outputs.py) and apply regardless of which
# subscription a node came from.
SUBSCRIBE_INFO_KEY = "subscribe"

# Fixed policy-group names for the two "invalid_proxy_node" mechanisms
# (subscription-info nodes / invalid nodes). The one definition all three
# client formats -- outputs.py (sing-box, Surge) and mihomo.py -- render
# them under, and the names a rules.toml outbound would have to use to
# target them.
SUBSCRIBE_GROUP_NAME = "订阅计划"
INVALID_GROUP_NAME = "无效节点"



def load_invalid_proxy_node_patterns(path: Path) -> dict[str, list[re.Pattern[str]]]:
    """Load settings.json's "invalid_proxy_node" object as {key: compiled
    patterns}. Each value is a regex string or list of them. The reserved
    key SUBSCRIBE_INFO_KEY ("subscribe") applies to every node regardless
    of subscription; every other key names a "subscribe" entry (see
    config/subscriptions.json) and applies only to nodes tagged with that
    subscription -- see is_invalid_proxy_node()/build_outbounds().

    Best-effort: a missing file/property, a non-object value, or an
    unparseable pattern contributes nothing rather than aborting the
    build."""
    data = load_settings_object(path, ignoring="ignoring 'invalid_proxy_node'")
    if data is None:
        return {}

    raw = data.get("invalid_proxy_node")
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        log(f"{path}: 'invalid_proxy_node' is not a JSON object; ignoring",
            level=Level.WARNING)
        return {}

    result: dict[str, list[re.Pattern[str]]] = {}
    for key, value in raw.items():
        patterns = _compile_patterns(
            _coerce_pattern_strings(value), path=path,
            prop=f"invalid_proxy_node[{key}]")
        if patterns:
            result[key] = patterns
    return result


def is_invalid_proxy_node(name: str, patterns: list[re.Pattern[str]]) -> bool:
    """True if `name` matches any of `patterns` (case-sensitive search())."""
    return any(p.search(name) for p in patterns)


def direct_singbox_outbound(tag: str) -> dict[str, Any]:
    """sing-box outbound for an invalid_proxy_node match: keeps
    the tag referenceable but routes straight to `direct`, no conversion."""
    return {"tag": tag, "type": "direct"}


def direct_surge_line(tag: str) -> str:
    """Surge [Proxy] line for an invalid_proxy_node match:
    `<tag> = DIRECT`. Uppercase to match the canonical form written
    everywhere else, including rules/route_output.py's route configs."""
    return f"{tag} = DIRECT"



# ===========================================================================
# Batch orchestration
# ===========================================================================

def _convert_nodes(proxies: list[dict[str, Any]],
                   invalid_proxy_node_patterns: dict[str, list[re.Pattern[str]]] | None, *,
                   escape_equals: bool, convert: Callable[[str, dict[str, Any]], Any],
                   direct: Callable[[str], Any], direct_desc: str
                   ) -> tuple[list[Any], list[str], list[str]]:
    """The one implementation behind build_outbounds()/build_proxy_lines().

    Each node is checked against `invalid_proxy_node_patterns[SUBSCRIBE_INFO_KEY]`
    first (applies regardless of subscription), then against the entry
    keyed by the node's own subscription name; either match emits
    `direct(display_name)` -- a bare direct entry, its name unmarked (no
    prefix). Anything else goes to `convert(display_name, proxy)`, and a
    None result (unsupported node) is dropped.

    Matching always uses the bare sanitized name, never the prefixed one,
    so the configured regexes never have to account for a prefix.

    Returns (entries, subscribe_info_tags, invalid_tags): the latter two
    are the final tags of the bare direct entries that matched each
    mechanism, in emission order, so outputs.py can group them into the
    fixed "Subscribe"/"Invalid" policy groups."""
    invalid_proxy_node_patterns = invalid_proxy_node_patterns or {}
    subscribe_info_patterns = invalid_proxy_node_patterns.get(SUBSCRIBE_INFO_KEY) or []
    needs_prefix = needs_subscription_prefix(proxies)
    entries: list[Any] = []
    subscribe_info_tags: list[str] = []
    invalid_tags: list[str] = []
    for p in proxies:
        raw_name = p.get("name")
        if not raw_name:
            continue
        name = sanitize_name(raw_name, escape_equals=escape_equals)
        display_name = format_node_name(p, needs_prefix=needs_prefix, escape_equals=escape_equals)

        if subscribe_info_patterns and is_invalid_proxy_node(name, subscribe_info_patterns):
            log(f"'{display_name}': matches 'invalid_proxy_node.{SUBSCRIBE_INFO_KEY}'; "
                f"emitting as {direct_desc}", level=Level.NOTE)
            entries.append(direct(display_name))
            subscribe_info_tags.append(display_name)
            continue

        own_invalid_patterns = invalid_proxy_node_patterns.get(p.get(SUBSCRIPTION_NAME_KEY))
        if own_invalid_patterns and is_invalid_proxy_node(name, own_invalid_patterns):
            log(f"'{display_name}': matches 'invalid_proxy_node' for "
                f"its subscription; emitting as {direct_desc}", level=Level.NOTE)
            entries.append(direct(display_name))
            invalid_tags.append(display_name)
            continue

        entry = convert(display_name, p)
        if entry is not None:
            entries.append(entry)
    return entries, subscribe_info_tags, invalid_tags


def build_outbounds(proxies: list[dict[str, Any]],
                    invalid_proxy_node_patterns: dict[str, list[re.Pattern[str]]] | None = None
                    ) -> tuple[list[dict[str, Any]], list[str], list[str]]:
    """Convert `proxies` into sing-box outbounds; see _convert_nodes() for
    the matching/prefixing rules and the returned (outbounds,
    subscribe_info_tags, invalid_tags) contract."""
    return _convert_nodes(
        proxies, invalid_proxy_node_patterns, escape_equals=False,
        convert=singbox.convert_proxy, direct=direct_singbox_outbound,
        direct_desc="a bare direct outbound (no protocol conversion)")


def build_proxy_lines(proxies: list[dict[str, Any]],
                      invalid_proxy_node_patterns: dict[str, list[re.Pattern[str]]] | None = None
                      ) -> tuple[list[str], list[str], list[str]]:
    """Surge-line equivalent of build_outbounds(): identical matching and
    prefixing rules, emitting `<tag> = DIRECT` lines and handing normal
    nodes to surge.convert_proxy()."""
    return _convert_nodes(
        proxies, invalid_proxy_node_patterns, escape_equals=True,
        convert=surge.convert_proxy, direct=direct_surge_line,
        direct_desc="'DIRECT' (no protocol conversion)")
