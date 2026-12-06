"""settings.json special_groups: resolving one group's "patterns" list
into an ordered, deduped member list, and topologically ordering every
group by its "source": "group" dependencies so that settings.json's own
declaration order never matters.

"source" reference for a group's "patterns":

    {"source": "proxy", "regex": ..., "include": ..., "exclude": ...}
      `regex` matches regions.json *codes*; matching regions' node lists
      come from `grouped_by_region`, already computed for the region
      selectors themselves.

    {"source": "group", ...}
      `regex` matches the *names* of already-built groups -- region
      selectors or other special_groups. Building in dependency order
      (see order_special_groups()) makes settings.json's own
      declaration order free.

    {"source": "node", ...}
      `regex` matches each node's own final tag/name -- including the
      "[Sub]-" prefix and the "LatestUpdate" node, which region grouping
      deliberately excludes. Reach for this to pick nodes by NAME
      CONVENTION rather than country. (Subscribe-info/invalid nodes carry
      no name marker anymore -- they're told apart by membership in the
      fixed "Subscribe"/"Invalid" policy groups outputs.py builds from
      settings.json's "invalid_proxy_node" instead.)

A plain alternation ("A|B|C") orders its results by alternative rather
than by the underlying pool's order -- see match_in_pattern_order().
include/exclude then filter whatever the source matched. A group's
members are every pattern's results concatenated and deduped.

Split out of groups.py, which calls resolve_pattern_members() and
order_special_groups() from build_special_groups().
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from ..console import log, Level


def _filter_include_exclude(names: list[str], include: Any, exclude: Any, *,
                            path: Path, group_name: str, pattern_index: int
                            ) -> list[str]:
    """Keep only names matching `include` (if non-empty), then drop any
    matching `exclude` (if non-empty); either absent/empty is a no-op.
    An unparseable include/exclude is a WARNING, treated as absent."""
    result = names
    if isinstance(include, str) and include.strip():
        try:
            inc = re.compile(include)
        except re.error as exc:
            log(f"{path}: special_groups['{group_name}'].patterns[{pattern_index}]."
                f"include ({include!r}) is not a valid regex: {exc}; ignoring 'include'",
                level=Level.WARNING)
        else:
            result = [n for n in result if inc.search(n)]
    if isinstance(exclude, str) and exclude.strip():
        try:
            exc_re = re.compile(exclude)
        except re.error as exc:
            log(f"{path}: special_groups['{group_name}'].patterns[{pattern_index}]."
                f"exclude ({exclude!r}) is not a valid regex: {exc}; ignoring 'exclude'",
                level=Level.WARNING)
        else:
            result = [n for n in result if not exc_re.search(n)]
    return result


def _split_top_level_alternatives(regex_str: str) -> list[str] | None:
    """Split `regex_str` on top-level '|' operators ("A|B|C" ->
    ["A","B","C"]), tracking paren/bracket depth and escapes so a '|'
    inside a group or class isn't mistaken for one. Returns None on
    unbalanced input rather than risk misreading a genuine construct."""
    alternatives: list[str] = []
    current: list[str] = []
    paren_depth = 0
    in_class = False
    i, n = 0, len(regex_str)
    while i < n:
        ch = regex_str[i]
        if ch == "\\" and i + 1 < n:
            current.append(regex_str[i:i + 2])
            i += 2
            continue
        if in_class:
            current.append(ch)
            if ch == "]":
                in_class = False
        elif ch == "[":
            in_class = True
            current.append(ch)
        elif ch == "(":
            paren_depth += 1
            current.append(ch)
        elif ch == ")":
            paren_depth -= 1
            if paren_depth < 0:
                return None
            current.append(ch)
        elif ch == "|" and paren_depth == 0:
            alternatives.append("".join(current))
            current = []
        else:
            current.append(ch)
        i += 1
    if paren_depth != 0 or in_class:
        return None
    alternatives.append("".join(current))
    return alternatives


def match_in_pattern_order(regex_str: str, compiled: re.Pattern[str],
                            candidates: list[str]) -> list[str]:
    """Which of `candidates` match, ordered by which top-level
    alternative matched first, then by `candidates`' own order -- e.g.
    "B|A" over ["A","B"] returns ["B","A"]. Falls back to matching the
    whole pattern in `candidates`' order when there's nothing to
    reorder."""
    alternatives = _split_top_level_alternatives(regex_str)
    if not alternatives or len(alternatives) < 2:
        return [c for c in candidates if compiled.search(c)]

    matched: list[str] = []
    seen: set[str] = set()
    for alt in alternatives:
        try:
            alt_re = re.compile(alt)
        except re.error:
            continue
        for c in candidates:
            if c not in seen and alt_re.search(c):
                seen.add(c)
                matched.append(c)
    return matched


def resolve_pattern_members(pattern: dict[str, Any], *, regions: dict[str, dict[str, Any]],
                             grouped_by_region: dict[str, list[str]],
                             existing_group_names: list[str],
                             all_node_names: list[str],
                             group_name: str, pattern_index: int, path: Path) -> list[str]:
    """One pattern's contribution to its group's members -- see the
    "source" reference at the top of this module."""
    source = pattern.get("source")
    regex_str = pattern.get("regex")
    if not isinstance(regex_str, str) or not regex_str.strip():
        log(f"{path}: special_groups['{group_name}'].patterns[{pattern_index}] has a "
            f"missing/empty 'regex'; skipping this pattern", level=Level.WARNING)
        return []
    try:
        compiled = re.compile(regex_str)
    except re.error as exc:
        log(f"{path}: special_groups['{group_name}'].patterns[{pattern_index}] has an "
            f"unparseable 'regex' ({regex_str!r}): {exc}; skipping this pattern",
            level=Level.WARNING)
        return []

    if source == "proxy":
        # Candidates are regions.json's codes in file order;
        # match_in_pattern_order() reorders for a plain alternation.
        ordered_codes = match_in_pattern_order(regex_str, compiled, list(regions))
        matched: list[str] = []
        seen: set[str] = set()
        for code in ordered_codes:
            for name in grouped_by_region.get(code, []):
                if name not in seen:
                    seen.add(name)
                    matched.append(name)
    elif source == "group":
        matched = match_in_pattern_order(regex_str, compiled, existing_group_names)
    elif source == "node":
        # The only source that reaches a node by NAME rather than by the
        # country/group it landed in.
        matched = match_in_pattern_order(regex_str, compiled, all_node_names)
    else:
        log(f"{path}: special_groups['{group_name}'].patterns[{pattern_index}] has an "
            f"unrecognized 'source' {source!r} (expected 'proxy', 'group', or 'node'); "
            f"skipping this pattern", level=Level.WARNING)
        return []

    return _filter_include_exclude(matched, pattern.get("include"), pattern.get("exclude"),
                                   path=path, group_name=group_name, pattern_index=pattern_index)


def _group_pattern_dependencies(spec: Any, *, self_name: str,
                                special_group_names: set[str]) -> set[str]:
    """Which other special_groups names `spec`'s "source": "group"
    patterns could match. Feeds order_special_groups()'s dependency
    graph only, never member resolution. Region names are excluded --
    they're built first and need no ordering."""
    if not isinstance(spec, dict):
        return set()
    patterns = spec.get("patterns")
    if not isinstance(patterns, list):
        return set()
    deps: set[str] = set()
    for pattern in patterns:
        if not isinstance(pattern, dict) or pattern.get("source") != "group":
            continue
        regex_str = pattern.get("regex")
        if not isinstance(regex_str, str) or not regex_str.strip():
            continue
        try:
            compiled = re.compile(regex_str)
        except re.error:
            continue
        deps |= {n for n in special_group_names
                 if n != self_name and compiled.search(n)}
    return deps


def order_special_groups(special_groups_config: dict[str, Any], *,
                          path: Path) -> list[str]:
    """Order the group keys so a group whose "source": "group" patterns
    could match another is built after it (Kahn's topological sort). Ties
    keep declaration order. A cycle has no valid ordering -- logged as a
    WARNING, with the groups involved falling back to declared order."""
    names = list(special_groups_config.keys())
    name_set = set(names)
    deps = {name: _group_pattern_dependencies(
        special_groups_config.get(name), self_name=name,
        special_group_names=name_set)
        for name in names}

    dependents: dict[str, list[str]] = {name: [] for name in names}
    remaining_in_degree: dict[str, int] = {name: 0 for name in names}
    for name, needed in deps.items():
        for dep in needed:
            remaining_in_degree[name] += 1
            dependents[dep].append(name)

    order: list[str] = []
    pending = names
    while pending:
        ready = [n for n in pending if remaining_in_degree[n] == 0]
        if not ready:
            log(f"{path}: special_groups {sorted(pending)!r} reference each other "
                f"in a cycle via 'source': 'group' patterns; no valid build order "
                f"exists, so building them in settings.json's original order "
                f"instead (some may end up with fewer members than expected)",
                level=Level.WARNING)
            order.extend(pending)
            break
        order.extend(ready)
        pending = [n for n in pending if n not in ready]
        for n in ready:
            for dependent in dependents[n]:
                remaining_in_degree[dependent] -= 1
    return order