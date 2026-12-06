"""settings.json's "special_groups": config loading, bridge-platform
parsing, and the two per-platform member-list sanity checks
(bridge-excluded references, and references to names that don't exist
at all).

groups.py calls into this module from build_special_groups(); callers
that only need the raw config import load_special_groups() from here.

"bridge": ["singbox", "surge", "mihomo"] (optional on a group's own spec) --
which platform(s) that group is generated for. Present -> only those
platforms get the group at all; absent -> compatible with all platforms
(the default). A member that names another special_groups entry
excluded from a given platform is dropped from that platform's
rendering of THIS group (with a WARNING) rather than emitted as a
dangling reference -- see drop_excluded_members() and its callers in
groups.py.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from ..console import log, Level
from ..platforms import PLATFORMS
from ..settings import load_settings_object

# Recognized "bridge" platform names.
_BRIDGE_PLATFORMS = PLATFORMS


def parse_bridge(spec: dict[str, Any], *, path: Path, group_name: str) -> set[str] | None:
    """Parse a group spec's optional "bridge". Returns None when absent
    (unrestricted -- compatible with all platforms) or a set of the
    recognized platform names it's restricted to.

    Best-effort: a non-array value is a WARNING, ignored (treated as
    absent); an unrecognized entry within an otherwise-valid array is a
    WARNING and just that entry is dropped. An array that ends up empty
    (explicitly empty, or every entry unrecognized) is itself a WARNING --
    the group won't be generated for any platform, which is very likely
    not what was intended."""
    bridge = spec.get("bridge")
    if bridge is None:
        return None
    if not isinstance(bridge, list):
        log(f"{path}: special_groups['{group_name}'].bridge is not a JSON array; "
            f"ignoring (treating this group as compatible with all platforms)",
            level=Level.WARNING)
        return None

    platforms: set[str] = set()
    for entry in bridge:
        if isinstance(entry, str) and entry.strip().lower() in _BRIDGE_PLATFORMS:
            platforms.add(entry.strip().lower())
        else:
            log(f"{path}: special_groups['{group_name}'].bridge entry {entry!r} is not "
                f"one of {_BRIDGE_PLATFORMS!r}; ignoring this entry", level=Level.WARNING)
    if not platforms:
        log(f"{path}: special_groups['{group_name}'].bridge has no recognized platform "
            f"left after validation; this group will not be generated for ANY platform",
            level=Level.WARNING)
    return platforms


def group_enabled_for(built_group: dict[str, Any], platform: str) -> bool:
    """Whether `built_group` (as produced by build_special_groups()) is
    generated for `platform` ('singbox', 'surge' or 'mihomo'), per its "bridge"."""
    bridge = built_group.get("bridge")
    return bridge is None or platform in bridge


def drop_excluded_members(members: list[str], excluded_names: set[str], *,
                           group_name: str, platform: str) -> list[str]:
    """`members` with any name in `excluded_names` removed -- a member that
    refers to another special_groups entry which isn't generated for
    `platform` (via that entry's own "bridge") would otherwise be emitted
    as a dangling reference. Logs a WARNING listing what was dropped, if
    anything was."""
    if not excluded_names:
        return members
    filtered = [m for m in members if m not in excluded_names]
    if len(filtered) != len(members):
        dropped = [m for m in members if m in excluded_names]
        log(f"special group '{group_name}' ({platform}): dropping member(s) "
            f"{dropped!r} -- excluded from {platform} via their own 'bridge'",
            level=Level.WARNING)
    return filtered


def check_unknown_members(members: list[str], valid_names: set[str], *,
                           group_name: str, platform: str) -> None:
    """Warn about any `members` entry that isn't the name of any node,
    region selector, or special group enabled for `platform`.

    Call this only once `valid_names` reflects EVERY group that got
    built for `platform` -- i.e. after build_special_groups() has
    finished all of them, not part-way through. That's what makes the
    check independent of settings.json's declaration order: a group
    declared first can reference one declared last without a false
    warning, because by the time this runs both have already been
    resolved into `valid_names`.

    A name can end up unknown for several reasons this function can't
    tell apart -- a typo in a native "outbounds"/"members" entry, a
    special_groups key that was renamed or deleted from settings.json
    but is still referenced somewhere, or (if it was meant to name
    another special group) that group being excluded from `platform` via
    its own "bridge". That last case is normally caught earlier, with a
    more specific message, by drop_excluded_members() -- this is the
    catch-all for whatever's left."""
    for m in members:
        if m not in valid_names:
            log(f"special group '{group_name}' ({platform}): member '{m}' doesn't "
                f"match any node, region selector, or special group built for "
                f"{platform} -- check for a typo, a renamed/removed name, or (if "
                f"it should reference another special group) whether that group is "
                f"excluded from {platform} via its own 'bridge'", level=Level.WARNING)


# The one special_groups key excluded from the "emoji" prefixing feature
# (see group_display_name()): the fixed anchor group other groups build on
# via "source": "group" patterns that reference it by this exact bare name
# (its own settings.json 'remark' calls it out as "固定策略组，不要删除" --
# a fixed policy group, do not delete).
PROTECTED_GROUP_NAME = "proxy"


def group_display_name(group_name: str, spec: Any) -> str:
    """The name special_groups['<group_name>'] is actually built and
    rendered under: `group_name` prefixed with "<emoji> " when `spec` has
    a non-empty 'emoji' string, except for PROTECTED_GROUP_NAME, which is
    never prefixed regardless of its own 'emoji' (if one is even set).

    Every module that renders a special group's name, or keys its own
    data by that name, MUST call this rather than using the raw
    settings.json key directly -- build_special_groups() bakes the result
    into a built group's "name" once (so every downstream member
    reference, sing-box tag, Surge policy name, and mihomo group name
    already agrees), and proxy/mihomo.py's build_group_filters() calls it
    a second time, independently, to key its own name->filter map the
    same way (mihomo builds that map straight from the raw config,
    ahead of and separately from build_special_groups()). A mismatch
    between the two call sites is exactly the "policy group not defined"
    class of failure this function exists to prevent.

    A non-string/empty 'emoji', or `spec` not being a JSON object, is a
    no-op (returns `group_name` unchanged) rather than an error --
    per-field validation happens in config_validate.py."""
    if group_name == PROTECTED_GROUP_NAME:
        return group_name
    if not isinstance(spec, dict):
        return group_name
    emoji = spec.get("emoji")
    if not isinstance(emoji, str) or not emoji.strip():
        return group_name
    return f"{emoji.strip()} {group_name}"


def resolve_outbound_display_names(special_groups_config: dict[str, Any]) -> dict[str, str]:
    """{raw special_groups key: its emoji-prefixed display name} for every
    entry in `special_groups_config` -- see group_display_name().

    The rules pipeline (proxy_tools/rules/route_output.py) uses this to
    translate a rules.toml block's raw 'outbound' -- a bare special_groups
    key such as "国外AI", or the "direct" sentinel -- into the exact name
    the proxy pipeline (proxy/outputs.py, proxy/mihomo.py) actually
    renders that group under, before writing it into generated/rules'
    singbox route.rules "outbound", Surge RULE-SET lines, or mihomo policy
    references. Without this, the rules- and proxy- pipelines' outputs --
    merged together later by the assemble stage -- disagree on every emoji-
    prefixed group's name, which is exactly the "surge.conf references
    undefined policy" class of failure assemble/verify.py's
    verify_surge_policy_groups() catches.

    A raw name with no matching entry here (e.g. "direct", which is a
    sentinel rather than a special_groups key) is simply absent from the
    returned map, and callers are expected to fall back to the raw name
    unchanged (e.g. via `.get(raw, raw)`) rather than treat that as an
    error."""
    return {name: group_display_name(name, spec)
            for name, spec in special_groups_config.items()}


def load_special_groups(path: Path) -> dict[str, Any]:
    """Load settings.json's optional "special_groups" (an ordered
    {name: spec} map). Best-effort: a missing file/property returns {};
    per-group validation happens in build_special_groups()."""
    data = load_settings_object(path, ignoring="ignoring 'special_groups'")
    if data is None:
        return {}
    special_groups = data.get("special_groups")
    if special_groups is None:
        return {}
    if not isinstance(special_groups, dict):
        log(f"{path}: 'special_groups' is not a JSON object; ignoring", level=Level.WARNING)
        return {}
    return special_groups