"""Undefined policy-group references: which names a merged config uses
without defining, who wrote each one, and why it isn't defined.

The *what* comes from the production verifiers themselves, run on the
merged config of the synthetic build (so "defined" means exactly what
assemble counts as defined: the template's own groups, the proxy
pipeline's emission rules, bridge exclusions, everything). This module
only adds the *who* and the *why*:

  who   a rules.toml block (file:line), found through the same
        route_output.aggregate_policy_refs() that wrote the aggregate, or
        a template line, or -- when neither says it -- a special_groups
        member reference;
  why   the name is declared nowhere (typo / never added -> a "did you
        mean" and a special_groups snippet to paste), or declared but
        excluded from this platform by its `bridge`, or declared and
        allowed but not emitted (the pipeline's own WARNING says why, and
        is quoted).
"""
from __future__ import annotations

import difflib
import re
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..assemble.build import build_singbox_config, build_surge_config
from ..assemble.mihomo import build_mihomo_config, verify_mihomo_config
from ..assemble.verify import (verify_singbox_policy_groups, verify_surge_include_other_group,
                               verify_surge_policy_groups)
from ..console import Level, capture_logs
from ..platforms import SINGBOX, SURGE
from ..proxy.groups_config import group_display_name
from ..proxy.naming import INVALID_GROUP_NAME, SUBSCRIBE_GROUP_NAME
from ..rules.route_output import aggregate_policy_refs
from ..rules.rules_file import RuleGroup
from .findings import ERROR, Finding
from .inputs import Inputs
from .synth import offline

_MIHOMO_UNDEFINED_RE = re.compile(r"rule policy '([^']+)' is not a defined")
_SCAFFOLD = ('"{name}": {{ "type": "custom", "patterns": '
             '[ {{ "source": "group", "regex": "^proxy$" }} ] }}')


@dataclass(frozen=True)
class Declared:
    """One settings.json special_groups entry."""
    key: str
    display: str
    bridge: frozenset[str] | None    # None: every platform

    def enabled_for(self, platform: str) -> bool:
        return self.bridge is None or platform in self.bridge


def declared_groups(special_groups: dict[str, Any]) -> list[Declared]:
    out = []
    for key, spec in special_groups.items():
        bridge = spec.get("bridge") if isinstance(spec, dict) else None
        out.append(Declared(
            key=key, display=group_display_name(key, spec),
            bridge=frozenset(b for b in bridge if isinstance(b, str)) if isinstance(bridge, list) else None))
    return out


@dataclass
class Undefined:
    """What one platform's verification found wrong in the merged config."""
    names: list[str]      # referenced, never defined
    other: list[str]      # any other verifier complaint (duplicates, rule-providers, ...)


def find_undefined(platform: str, inp: Inputs, *, proxy_dir: Path, rules_dir: Path) -> Undefined | None:
    """The production verifiers' verdict on `platform`'s merged config, or
    None when the merge itself failed (a template problem the assemble run
    reports in its own words)."""
    with capture_logs(), offline():
        if platform == SURGE:
            content = build_surge_config(inp.surge_template, proxy_dir / "surge.conf", rules_dir)
            if content is None:
                return None
            _, missing_include = verify_surge_include_other_group(content)
            return Undefined(sorted(set(verify_surge_policy_groups(content)) | set(missing_include)), [])
        if platform == SINGBOX:
            doc = build_singbox_config(inp.singbox_template, proxy_dir / "singbox.json", rules_dir)
            return None if doc is None else Undefined(verify_singbox_policy_groups(doc), [])
        content = build_mihomo_config(inp.mihomo_template, proxy_dir / "mihomo.yaml", rules_dir)
        if content is None:
            return None
        names, other = [], []
        for problem in verify_mihomo_config(content):
            match = _MIHOMO_UNDEFINED_RE.search(problem)
            (names if match else other).append(match.group(1) if match else problem)
        return Undefined(sorted(set(names)), other)


def _template_lines(path: Path, name: str) -> list[tuple[int, str]]:
    """(line number, trimmed line) of `path`'s lines that carry `name` as a
    whole token."""
    token = re.compile(r"(?:^|(?<=[\s,\"'\[\]{}:=(]))" + re.escape(name) + r"(?=$|[\s,\"'\[\]{}:=)])")
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return []
    return [(i, line.strip()[:100]) for i, line in enumerate(text.splitlines(), 1) if token.search(line)]


def _warnings_about(logs: list[tuple[Level, str]], *names: str) -> list[str]:
    seen, out = set(), []
    for level, message in logs:
        if level in (Level.WARNING, Level.ERROR) and any(n and n in message for n in names) \
                and message not in seen:
            seen.add(message)
            out.append(message if len(message) <= 220 else message[:217] + "...")
    return out


def explain(name: str, platforms: list[str], *, inp: Inputs, declared: list[Declared],
            rule_groups: list[tuple[RuleGroup, str]], build_logs: list[tuple[Level, str]]
            ) -> Finding:
    """One Finding for the undefined `name`, as seen on `platforms`.
    `rule_groups` are the (block, platform) pairs whose aggregate names
    it; `build_logs` are the proxy-stage diagnostics of the synthetic
    build."""
    by_display = {d.display: d for d in declared}
    by_key = {d.key: d for d in declared}
    entry = by_display.get(name) or by_key.get(name)

    where: list[str] = []
    seen_blocks: set[int] = set()
    for block, _platform in rule_groups:
        if id(block) in seen_blocks:
            continue
        seen_blocks.add(id(block))
        line = block.outbound_line or block.line
        where.append(f"{inp.rel(inp.rules)}:{line}  block '{block.name}' names it as its outbound"
                     if block.outbound_line else
                     f"{inp.rel(inp.rules)}:{line}  block '{block.name}' (no outbound line)")
    for platform in platforms:
        for lineno, text in _template_lines(inp.template(platform), name)[:3]:
            where.append(f"{inp.rel(inp.template(platform))}:{lineno}  {text}")
    if not where:
        where.append("a special_groups member/pattern reference (no rules.toml block or template "
                     "line names it directly)")

    details, fix = [], []
    if entry is None:
        details.append(f"'{name}' is not a special_groups key, not a display name, not defined by "
                       f"the template, and not a built-in policy")
        pool = sorted({d.key for d in declared} | {d.display for d in declared}
                      | {SUBSCRIBE_GROUP_NAME, INVALID_GROUP_NAME})
        close = difflib.get_close_matches(name, pool, n=3, cutoff=0.45)
        if close:
            details.append("closest defined names: " + ", ".join(f"'{c}'" for c in close))
        if rule_groups:
            fix.append(f"either correct the outbound line in {inp.rel(inp.rules)}"
                       + (f" (e.g. to '{close[0]}')" if close else "")
                       + f", or define the group in {inp.rel(inp.settings)} under special_groups:")
            fix.append("    " + _SCAFFOLD.format(name=name))
        else:
            fix.append(f"define it, or stop referencing it -- in {inp.rel(inp.settings)} "
                       f"special_groups, or the template that names it")
    else:
        blocked = [p for p in platforms if not entry.enabled_for(p)]
        if blocked:
            details.append(f"special_groups['{entry.key}'] exists but its \"bridge\" "
                           f"({', '.join(sorted(entry.bridge or ()))}) leaves out "
                           f"{', '.join(blocked)}")
            fix.append(f"add {', '.join(repr(p) for p in blocked)} to that group's \"bridge\", or scope the "
                       f"group off those platforms in {inp.rel(inp.rules)} "
                       f"(e.g. `rule-files-only = true` under its `[groups.{blocked[0]}]` table)")
        else:
            details.append(f"special_groups['{entry.key}'] is declared for "
                           f"{', '.join(platforms)} but was not emitted there")
            for message in _warnings_about(build_logs, entry.key, entry.display):
                details.append("build said: " + message)
            fix.append("give the group at least one member on those platforms (a pattern that matches "
                       "something, or -- for mihomo -- a `use` / `include-all-providers` node "
                       "source), or drop the reference")
    return Finding("E101" if rule_groups else "E103", ERROR,
                   f"policy group '{name}' is referenced but not defined on "
                   f"{', '.join(platforms)}", where, details, fix)


def analyse(platform: str, inp: Inputs, *, proxy_dir: Path, rules_dir: Path,
            block_results: list, outbound_names: dict[str, str]
            ) -> tuple[Undefined | None, dict[str, list[RuleGroup]]]:
    """(the verifiers' verdict on `platform`, {policy: rule groups whose
    aggregate names it})."""
    tag_to_block = {rs.tag: block for block, rule_sets in block_results for rs in rule_sets}
    users: dict[str, list[RuleGroup]] = defaultdict(list)
    for tag, _rule_type, policy in aggregate_policy_refs(block_results, platform, outbound_names):
        block = tag_to_block.get(tag)
        if block is not None and block not in users[policy]:
            users[policy].append(block)
    return find_undefined(platform, inp, proxy_dir=proxy_dir, rules_dir=rules_dir), dict(users)
