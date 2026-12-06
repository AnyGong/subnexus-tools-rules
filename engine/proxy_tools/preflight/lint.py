"""Static checks on the hand-edited inputs -- the mistakes that can be
recognised from the files alone, before any build.

  E102  a rules.toml group that reaches an aggregate has no `proxy` set
  E106  an outbound spelled like the `direct` sentinel but not exactly it
  E201  two rules.toml groups that file under the same name
  E301  a special_groups name a client format cannot carry
  E302  two special groups (or one and a fixed group) with the same name
  W301  a `source: group` pattern that matches no group at all
  W302  a `source: proxy` pattern that matches no region code

Whether an outbound *resolves* is not decided here: that depends on what
the pipelines emit per platform, so refs.py asks the production verifiers
instead of restating their rules.
"""
from __future__ import annotations

import re
from collections import defaultdict
from typing import Any

from ..proxy.naming import INVALID_GROUP_NAME, SUBSCRIBE_GROUP_NAME
from ..rules.route_output import block_is_aggregated
from ..rules.rules_file import RuleGroup, slugify_filename
from .findings import ERROR, WARNING, Finding
from .inputs import Inputs
from .refs import Declared

# Characters a policy-group name cannot carry in at least one client
# format: ',' and '=' delimit fields in Surge's [Proxy Group] lines; a
# control character or edge whitespace is mangled by every YAML/INI reader.
_UNSAFE_NAME_RE = re.compile(r"[,=\x00-\x1f]|^\s|\s$")


def lint_rules(inp: Inputs, blocks: list[RuleGroup], platforms: tuple[str, ...],
               declared: list[Declared]) -> list[Finding]:
    findings: list[Finding] = []
    rel = inp.rel(inp.rules)
    known = {d.key for d in declared} | {d.display for d in declared}

    for block in blocks:
        reaching = [p for p in platforms if block_is_aggregated(block, p)]
        if not reaching:
            continue        # rule files only: no aggregate names its outbound
        if not block.outbound:
            findings.append(Finding(
                "E102", ERROR, f"group '{block.name}' has no outbound set",
                [f"{rel}:{block.line}  header of '{block.name}'"],
                [f"a group's `proxy = \"...\"` key must name the policy group (or `\"direct\"`); "
                 f"without it the group is written into {', '.join(reaching)} with an empty policy"],
                [f"add `proxy = \"<policy group>\"` to the `[[groups]]` table"]))
        elif block.outbound != "direct" and block.outbound.lower() == "direct" \
                and block.outbound not in known:
            findings.append(Finding(
                "E106", ERROR, f"outbound '{block.outbound}' is not the `direct` sentinel",
                [f"{rel}:{block.outbound_line}  block '{block.name}'"],
                ["only the exact lower-case `direct` means \"no proxy\"; any other spelling is taken "
                 "as a policy-group name, and sing-box compares tags case-sensitively"],
                [f"write it as `proxy = \"direct\"`"]))

    by_slug: dict[str, list[RuleGroup]] = defaultdict(list)
    for block in blocks:
        by_slug[slugify_filename(block.name)].append(block)
    for slug, group in by_slug.items():
        if len(group) > 1:
            findings.append(Finding(
                "E201", ERROR, f"{len(group)} blocks file under the same name '{slug}'",
                [f"{rel}:{b.line}  '{b.name}'" for b in group],
                ["their generated rule-set files and tags would overwrite each other"],
                ["rename one of the blocks"]))
    return findings


def lint_special_groups(inp: Inputs, declared: list[Declared], special_groups: dict[str, Any],
                        region_codes: list[str], known_group_names: set[str]) -> list[Finding]:
    findings: list[Finding] = []
    rel = inp.rel(inp.settings)

    for d in declared:
        if not d.display.strip() or _UNSAFE_NAME_RE.search(d.display):
            findings.append(Finding(
                "E301", ERROR, f"special_groups name {d.display!r} cannot be used as a group name",
                [f"{rel}  special_groups['{d.key}']"],
                ["names may not contain ',' or '=' (they delimit Surge policy-group lines), control "
                 "characters, or leading/trailing whitespace"],
                ["rename the group (and any rules.toml outbound that uses the old name)"]))

    by_display: dict[str, list[str]] = defaultdict(list)
    for d in declared:
        by_display[d.display].append(d.key)
    for display, keys in by_display.items():
        clash = display in (SUBSCRIBE_GROUP_NAME, INVALID_GROUP_NAME)
        if len(keys) > 1 or clash:
            findings.append(Finding(
                "E302", ERROR, f"group name '{display}' is defined more than once",
                [f"{rel}  special_groups: {', '.join(repr(k) for k in keys)}"
                 + (" (a fixed policy group already has that name)" if clash else "")],
                ["one of the definitions would shadow the other in the client config"],
                ["give each group its own name (the emoji prefix counts toward it)"]))

    for d in declared:
        spec = special_groups.get(d.key)
        patterns = spec.get("patterns") if isinstance(spec, dict) else None
        for i, pattern in enumerate(patterns if isinstance(patterns, list) else []):
            if not isinstance(pattern, dict) or not isinstance(pattern.get("regex"), str):
                continue
            try:
                compiled = re.compile(pattern["regex"])
            except re.error:
                continue            # config_validate reports an invalid regex
            source = pattern.get("source")
            if source == "group" and not any(compiled.search(n) for n in known_group_names):
                findings.append(Finding(
                    "W301", WARNING,
                    f"special_groups['{d.key}'].patterns[{i}] matches no group",
                    [f"{rel}  regex {pattern['regex']!r} (source: group)"],
                    ["it is searched against group names only -- the other special groups and, when "
                     "enabled, the region groups -- and none contains a match, so it contributes no "
                     "member (a renamed group, or an emoji prefix under an anchored regex)"],
                    ["correct the regex, or delete the pattern"]))
            elif source == "proxy" and not any(compiled.search(c) for c in region_codes):
                findings.append(Finding(
                    "W302", WARNING,
                    f"special_groups['{d.key}'].patterns[{i}] matches no region",
                    [f"{rel}  regex {pattern['regex']!r} (source: proxy)"],
                    ["it is searched against the region codes in regions.json, and none contains a match"],
                    ["correct the regex, or add the region to regions.json"]))
    return findings


