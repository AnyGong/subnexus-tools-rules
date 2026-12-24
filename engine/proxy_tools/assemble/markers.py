"""The rule insertion markers of the Surge, mihomo and sing-box templates.

A marker is a comment line of a template (`#import rules` in surge.conf,
`#import rule-set` in mihomo.yaml) that says where the generated rule lines
go. JSON has no comments, so in singbox.json it is a string element of
"route.rules" (`"#import rules"`), which the generated rules replace. A typed
marker takes only the rule-sets of one kind, the kind being the
suffix of a rule-set's tag (`<slug>_<kind>`, see rules/rule_types.py):

    <marker>@process   the `*_process` rule-sets
    <marker>@domain    the `*_domain` rule-sets
    <marker>@ip        the `*_ip` rule-sets

The bare marker takes every kind no typed marker claims, so on its own it
takes them all. Each kind goes to exactly one place, in the order the rules
stage emitted it. A kind with no place to go, a repeated marker and an
unknown `@kind` are fatal: either would otherwise be an inert comment whose
rules land somewhere else, or nowhere.
"""
from __future__ import annotations

import re
from typing import Any

from ..rules.rule_types import RULE_TYPES

# {rule type, or None for the bare marker: its line index}
Markers = dict["str | None", int]
# [(generated rule line or sing-box rule object, its rule type or None when it has none)], in emission order
PlacedLines = list[tuple[Any, "str | None"]]


def marker_name(marker: str, rule_type: str | None) -> str:
    return marker if rule_type is None else f"{marker}@{rule_type}"


def find_markers(lines: list[str], marker: str) -> tuple[Markers, list[str]]:
    """(the template's markers, problems). A marker with an unknown `@kind`
    or one that repeats an earlier one is a problem, not a marker."""
    pattern = re.compile(rf"{re.escape(marker)}(?:@(\S*))?")
    markers: Markers = {}
    problems: list[str] = []
    for i, line in enumerate(lines):
        match = pattern.fullmatch(line.strip())
        if not match:
            continue
        rule_type = match.group(1)
        if rule_type is not None and rule_type not in RULE_TYPES:
            problems.append(f"{line.strip()!r} names an unknown rule type "
                            f"(expected {', '.join(RULE_TYPES)})")
        elif rule_type in markers:
            problems.append(f"{marker_name(marker, rule_type)!r} appears more than once")
        else:
            markers[rule_type] = i
    return markers, problems


def missing_markers(marker: str, markers: Markers) -> list[str]:
    """The markers the template still needs, as they are written: the bare
    one when it has none at all, else one per kind left without a place
    (a bare marker takes whatever the typed ones leave)."""
    if not markers:
        return [repr(marker)]
    if None in markers:
        return []
    return [repr(marker_name(marker, t)) for t in RULE_TYPES if t not in markers]


def unplaceable_lines(markers: Markers, placed: PlacedLines) -> list[Any]:
    """The generated lines of no known type, which only a bare marker can take."""
    return [] if None in markers else [line for line, rule_type in placed if rule_type is None]


def marker_bodies(markers: Markers, placed: PlacedLines) -> dict[int, list[Any]]:
    """{marker line index: the generated lines that go below it}."""
    typed = {t for t in markers if t is not None}
    return {idx: [line for line, rule_type in placed
                  if (rule_type == marker if marker else rule_type not in typed)]
            for marker, idx in markers.items()}
