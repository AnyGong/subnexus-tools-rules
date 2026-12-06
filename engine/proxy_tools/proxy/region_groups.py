"""Region grouping (config/regions.json): matching node names against
regions, and building the region selector/policy groups both client
formats show ahead of individual nodes.

Called from plan.py/outputs.py (grouping, display names) and
proxy/pipeline.py (loading).

Config read
-----------
    config/regions.json
        {"CODE": {"name", "emoji", "regex", "icon"}} -- see load_regions().
    config/settings.json
        "region_group"  regex string matched against regions.json's codes,
                        e.g. "HK|JP|TW" -- see load_region_group().

Display names
-------------
Country flag emojis are shown (DISPLAY_FLAG_EMOJI = True): region groups keep
their "<emoji> <name>" label and nodes keep whatever flag their own name
carries. Set DISPLAY_FLAG_EMOJI = False to go back to plain region `name`s and
flag-stripped node names. Either way, all MATCHING (regions.json regexes,
special_groups patterns) runs against the original, un-stripped names -- the
rename is a final display-only pass (see build_display_names()), so filtering
results are unchanged.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Iterable

from ..console import log, Level
from ..settings import load_settings_object
from .groups_patterns import match_in_pattern_order


# Whether country flag emojis appear in the FINAL output names (sing-box tags
# and Surge policy names) of region groups and nodes. Purely presentational --
# see the module docstring's "Display names".
DISPLAY_FLAG_EMOJI = True


# ===========================================================================
# Region grouping (regions.json)
# ===========================================================================

def load_regions(path: Path) -> dict[str, dict[str, Any]]:
    """Load regions.json as {code: {..., "_compiled": re.Pattern}} in file
    order -- order matters, since region_for_name() is first-match-wins.
    A missing/unparseable file raises RuntimeError; individual malformed
    entries are dropped with a WARNING."""
    if not path.exists():
        raise RuntimeError(f"{path} does not exist.")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise RuntimeError(f"could not parse {path} as JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise RuntimeError(f"{path} does not contain a JSON object at its top level")

    regions: dict[str, dict[str, Any]] = {}
    for code, entry in data.items():
        if not isinstance(entry, dict):
            log(f"{path}: dropping region '{code}' (not a JSON object)", level=Level.WARNING)
            continue
        pattern = entry.get("regex")
        if not isinstance(pattern, str) or not pattern.strip():
            log(f"{path}: dropping region '{code}' with a missing/empty 'regex'",
                level=Level.WARNING)
            continue
        try:
            # Case-sensitive on purpose: the \bXX\b country-code
            # alternatives (NO, IN, AT, ...) are common lowercase English
            # words, so case-insensitive matching would false-hit e.g.
            # "No Match"/"in transit" against Norway/India.
            compiled = re.compile(pattern)
        except re.error as exc:
            log(f"{path}: dropping region '{code}' with an unparseable 'regex' "
                f"({pattern!r}): {exc}", level=Level.WARNING)
            continue
        regions[code] = {**entry, "_compiled": compiled}
    return regions


def region_for_name(name: str, regions: dict[str, dict[str, Any]]) -> str | None:
    """First region code (in `regions`' order) whose regex matches `name`."""
    for code, region in regions.items():
        if region["_compiled"].search(name):
            return code
    return None


def names_matching_no_region(names: list[str], regions: dict[str, dict[str, Any]]) -> list[str]:
    """The `names` no region in `regions` matches, in their order: what
    group_names_by_region() leaves out, and so what no region-based group
    can ever contain."""
    return [name for name in names if region_for_name(name, regions) is None]


def load_region_group(path: Path) -> str | None:
    """Load settings.json's optional "region_group": a regex matched
    against regions.json's region *codes* (e.g. "HK|JP|TW"); only the
    matching regions get a standalone selector/policy group this run.

    Returns the (validated) regex string, or None -- meaning no standalone
    groups -- when the key is missing, empty, not a string, or not a valid
    regex. A legacy boolean is still understood: `true` means every region
    (".*"), `false` means none.

    This does NOT gate whether regions.json is loaded or matched --
    group_names_by_region() always runs, so a special_groups pattern with
    "source": "proxy" behaves identically either way. Only the standalone
    groups themselves disappear, and with them what a "source": "group"
    pattern matching their names can see."""
    data = load_settings_object(path, ignoring="treating 'region_group' as unset")
    if data is None:
        return None

    value = data.get("region_group")
    if value is None:
        return None
    if isinstance(value, bool):
        return ".*" if value else None
    if not isinstance(value, str):
        log(f"{path}: 'region_group' ({value!r}) is not a string; treating it as unset",
            level=Level.WARNING)
        return None
    value = value.strip()
    if not value:
        return None
    try:
        re.compile(value)
    except re.error as exc:
        log(f"{path}: 'region_group' ({value!r}) is not a valid regex: {exc}; "
            f"treating it as unset", level=Level.WARNING)
        return None
    return value


def select_region_codes(region_group: str | None,
                        regions: dict[str, dict[str, Any]]) -> list[str]:
    """The regions.json codes selected by `region_group`, which is matched
    against the codes themselves (not node names). A plain alternation
    orders the result by alternative, e.g. "TW|HK" -> ["TW", "HK"], the
    same convention special_groups' patterns use; anything else keeps
    regions.json's file order. None/empty selects nothing."""
    if not region_group:
        return []
    try:
        compiled = re.compile(region_group)
    except re.error:
        return []
    return match_in_pattern_order(region_group, compiled, list(regions))


def group_names_by_region(names: list[str], regions: dict[str, dict[str, Any]]
                          ) -> dict[str, list[str]]:
    """{region code: [matching names]} for every region matching at least
    one name; a name matching no region is simply omitted."""
    grouped: dict[str, list[str]] = {}
    for name in names:
        code = region_for_name(name, regions)
        if code is not None:
            grouped.setdefault(code, []).append(name)
    return grouped


def _group_label(code: str, region: dict[str, Any]) -> str:
    """"<emoji> <name>" label, falling back to the bare code. This is the
    name region groups are BUILT and matched under (so a special_groups
    "source": "group" pattern sees exactly what it always did); what is
    finally shown is region_display_label() -- see build_display_names()."""
    emoji = region.get("emoji") or ""
    name = region.get("name") or code
    return f"{emoji} {name}".strip()


def region_display_label(code: str, region: dict[str, Any]) -> str:
    """The label shown for a region group: its "<emoji> <name>" build label
    when DISPLAY_FLAG_EMOJI, else its plain `name` (or the code)."""
    if DISPLAY_FLAG_EMOJI:
        return _group_label(code, region)
    return region.get("name") or code


def _codes_to_emit(regions: dict[str, dict[str, Any]],
                   codes: list[str] | None) -> list[str]:
    """Region codes to emit groups for, in emission order: `codes` when
    given (already ordered -- see select_region_codes()), else every
    region in file order."""
    if codes is None:
        return list(regions)
    return [code for code in codes if code in regions]


def build_singbox_region_groups(names: list[str], regions: dict[str, dict[str, Any]], *,
                                grouped: dict[str, list[str]] | None = None,
                                codes: list[str] | None = None
                                ) -> list[dict[str, Any]]:
    """One sing-box `selector` outbound per selected region matching >=1
    of `names`. Pass `grouped` when the caller already computed it, to
    avoid re-running every region's regex. `codes` limits (and orders)
    the regions emitted -- see select_region_codes(); None means all."""
    grouped = group_names_by_region(names, regions) if grouped is None else grouped
    groups: list[dict[str, Any]] = []
    for code in _codes_to_emit(regions, codes):
        members = grouped.get(code)
        if not members:
            continue
        groups.append({
            "type": "selector",
            "tag": _group_label(code, regions[code]),
            "outbounds": members,
        })
    return groups


def build_surge_region_groups(names: list[str], regions: dict[str, dict[str, Any]], *,
                              grouped: dict[str, list[str]] | None = None,
                              codes: list[str] | None = None
                              ) -> list[str]:
    """One Surge `select` [Proxy Group] line per selected region matching
    >=1 of `names`: `<label> = select, node1, node2, ...`. `codes` as in
    build_singbox_region_groups()."""
    grouped = group_names_by_region(names, regions) if grouped is None else grouped
    lines: list[str] = []
    for code in _codes_to_emit(regions, codes):
        members = grouped.get(code)
        if not members:
            continue
        label = _group_label(code, regions[code])
        lines.append(f"{label} = select, " + ", ".join(members))
    return lines


# ===========================================================================
# Display names (no country flag emojis)
#
# Everything above is built and matched under the ORIGINAL names, so
# filtering is untouched. Just before rendering, the writers rename every
# node and region group to its display form via the {original: display}
# map from build_display_names().
# ===========================================================================

# A flag is a pair of regional-indicator symbols (U+1F1E6..U+1F1FF), e.g.
# U+1F1ED U+1F1F0 = the Hong Kong flag. One run of whitespace after it goes
# too, so "\U0001F1ED\U0001F1F0 Hong Kong 01" -> "Hong Kong 01" and
# "[Sub]-\U0001F1ED\U0001F1F0 Hong Kong" -> "[Sub]-Hong Kong".
_FLAG_EMOJI_RE = re.compile("[\U0001F1E6-\U0001F1FF]{2}\\s*")


def strip_flag_emoji(name: str) -> str:
    """`name` without country flag emojis (and the whitespace right after
    each), trimmed. Names without a flag come back unchanged."""
    if not _FLAG_EMOJI_RE.search(name):
        return name
    return _FLAG_EMOJI_RE.sub("", name).strip()


def region_label_map(regions: dict[str, dict[str, Any]], codes: list[str] | None,
                     grouped: dict[str, list[str]]) -> dict[str, str]:
    """{built label: display label} for each region group that was
    actually emitted (selected AND matching >=1 node)."""
    return {_group_label(code, regions[code]): region_display_label(code, regions[code])
            for code in _codes_to_emit(regions, codes) if grouped.get(code)}


def build_display_names(node_names: list[str], region_labels: dict[str, str],
                        reserved: Iterable[str] = ()) -> dict[str, str]:
    """{original name: display name} for every node and region group.

    Region groups get their display label; nodes lose their flag emojis
    only when DISPLAY_FLAG_EMOJI is off. `reserved` names (special groups, the LatestUpdate node) are
    never renamed and are never allowed to be collided with.

    Output tags must stay unique, so a rename that would land on a name
    already taken -- an unchanged name, a reserved name, or an earlier
    rename -- is skipped and that entry keeps its original name (with a
    WARNING); region groups are settled first, so a node never takes a
    region group's name. Names that are already display-clean claim their
    spot before any rename is considered."""
    candidates = (list(region_labels.items())
                  + [(name, name if DISPLAY_FLAG_EMOJI else strip_flag_emoji(name))
                     for name in node_names])

    display: dict[str, str] = {}
    claimed: set[str] = set(reserved)
    for original, shown in candidates:
        if shown == original:
            display[original] = original
            claimed.add(original)

    for original, shown in candidates:
        if original in display:
            continue
        if not shown or shown in claimed:
            log(f"'{original}': display name '{shown}' is empty or already used by "
                f"another node/group; keeping the original name", level=Level.WARNING)
            display[original] = original
            claimed.add(original)
            continue
        display[original] = shown
        claimed.add(shown)
    return display


def rename_special_groups(built_groups: list[dict[str, Any]],
                          show: Any) -> list[dict[str, Any]]:
    """Copy of build_special_groups()'s result with every member reference
    -- and a native sing-box "outbounds"/"default" -- passed through
    `show` (original name -> display name). Group names themselves are
    left alone."""
    renamed: list[dict[str, Any]] = []
    for g in built_groups:
        g2 = dict(g)
        g2["members"] = [show(m) for m in g["members"]]
        native = g.get("singbox")
        if isinstance(native, dict) and native:
            native2 = dict(native)
            extra = native2.get("outbounds")
            if isinstance(extra, list):
                native2["outbounds"] = [show(x) if isinstance(x, str) else x for x in extra]
            elif isinstance(extra, str):
                native2["outbounds"] = show(extra)
            if isinstance(native2.get("default"), str):
                native2["default"] = show(native2["default"])
            g2["singbox"] = native2
        renamed.append(g2)
    return renamed


def combine_surge_sections(proxy_lines: list[str],
                           region_group_lines: list[str]) -> str:
    """`[Proxy Group]` section (omitted if empty) then `[Proxy]`."""
    sections: list[str] = []
    if region_group_lines:
        sections.append("[Proxy Group]\n" + "\n".join(region_group_lines) + "\n")
    sections.append("[Proxy]\n" + "\n".join(proxy_lines) + ("\n" if proxy_lines else ""))
    return "\n".join(sections)