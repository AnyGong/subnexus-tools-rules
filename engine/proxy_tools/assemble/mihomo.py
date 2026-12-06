"""Merging generated content into templates/mihomo.yaml, and verifying the
result. Text-based like the Surge merge, so the template's comments, anchors
and layout survive untouched.

    proxy-providers              <- generated/proxy/mihomo.yaml
    proxy-group-filter-anchors   <- generated/proxy/mihomo.yaml
    proxy-groups                 <- generated/proxy/mihomo.yaml
    rule-providers    <- generated/rules/mihomo.yaml
    rules             <- generated/rules/mihomo.yaml, below its "#import rule-set" markers

The generated RULE-SET lines go in below the marker lines inside the template's
`rules:`, typed or bare (see markers.py); a rule-set's kind is the suffix of
its tag.

Sections are appended after the last entry already in the template's
property. A missing property or marker in the template is fatal.
"""
from __future__ import annotations

import re
from pathlib import Path

from .build import (rules_aggregate_fallback_url, rules_aggregate_retarget,
                    substitute_group_placeholders)
from .markers import find_markers, marker_bodies, missing_markers, unplaceable_lines
from .verify import split_top_level_commas
from ..console import log, Level
from ..file_io import load_rules_text, read_text
from ..rules.rule_types import RULE_TYPES

MIHOMO_RULES_MARKER = "#import rule-set"

BUILTIN_POLICIES = {"DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"}
_RULE_MODIFIERS = {"no-resolve", "src"}


def _find_key(lines: list[str], key: str) -> int | None:
    pattern = re.compile(rf"^{re.escape(key)}:\s*(#.*)?$")
    return next((i for i, line in enumerate(lines) if pattern.match(line)), None)


def _block_end(lines: list[str], start: int) -> int:
    for i in range(start + 1, len(lines)):
        line = lines[i]
        if line.strip() and not line[0].isspace() and not line.startswith("#"):
            return i
    return len(lines)


def _content_lines(lines: list[str], key: str) -> list[str]:
    start = _find_key(lines, key)
    if start is None:
        return []
    return [line.rstrip() for line in lines[start + 1:_block_end(lines, start)]
            if line.strip() and not line.lstrip().startswith("#")]


def _append_to_block(lines: list[str], key: str, body: list[str]) -> bool:
    start = _find_key(lines, key)
    if start is None:
        return False
    last = start
    for i in range(start + 1, _block_end(lines, start)):
        stripped = lines[i].strip()
        if stripped and not stripped.startswith("#"):
            last = i
    lines[last + 1:last + 1] = body
    return True


def _source_body(text: str | None, key: str, source_desc: str) -> list[str]:
    if text is None:
        log(f"skipping '{key}' content in mihomo.yaml ({source_desc} missing/unreadable)",
            level=Level.ERROR)
        return []
    body = _content_lines(text.splitlines(), key)
    if not body:
        log(f"{source_desc} has no '{key}' entries -- nothing to insert", level=Level.WARNING)
    return body


def _line_rule_type(line: str) -> str | None:
    """The kind of a generated `RULE-SET,<slug>_<kind>,...` line, None when
    it is not one."""
    fields = _rule_fields(line)
    if not fields or len(fields) < 2 or fields[0].upper() != "RULE-SET":
        return None
    kind = fields[1].rpartition("_")[2]
    return kind if kind in RULE_TYPES else None


def build_mihomo_config(template_path: Path, proxy_mihomo: Path, rules_source_dir: Path,
                        cdn_base_url: str | None = None) -> str | None:
    """`cdn_base_url` is forwarded to substitute_group_placeholders() --
    see its docstring."""
    template_text = read_text(template_path)
    if template_text is None:
        log("cannot build mihomo.yaml without a readable template", level=Level.FATAL)
        return None
    template_text, placeholder_err = substitute_group_placeholders(
        template_text, rules_source_dir, str(template_path), cdn_base_url=cdn_base_url)
    if placeholder_err:
        log(placeholder_err, level=Level.FATAL)
        return None

    lines = template_text.splitlines()
    markers, marker_problems = find_markers(lines, MIHOMO_RULES_MARKER)
    if marker_problems:
        log(f"{template_path}: {'; '.join(marker_problems)}", level=Level.FATAL)
        return None
    missing = [f"'{key}:'" for key in ("proxy-providers", "proxy-group-filter-anchors",
                                         "proxy-groups", "rule-providers", "rules")
               if _find_key(lines, key) is None]
    missing += missing_markers(MIHOMO_RULES_MARKER, markers)
    if missing:
        log(f"{template_path} is missing {', '.join(missing)} -- don't know where to insert "
            f"generated content", level=Level.FATAL)
        return None

    proxy_text = read_text(proxy_mihomo)
    rules_text, rules_source = load_rules_text(
        rules_source_dir, "mihomo.yaml", rules_aggregate_fallback_url("mihomo.yaml", rules_source_dir))
    rules_text = rules_aggregate_retarget(rules_text, cdn_base_url)

    counts = {}
    for key, text, source_desc in (("proxy-providers", proxy_text, str(proxy_mihomo)),
                                   ("proxy-group-filter-anchors", proxy_text, str(proxy_mihomo)),
                                   ("proxy-groups", proxy_text, str(proxy_mihomo)),
                                   ("rule-providers", rules_text, rules_source)):
        body = _source_body(text, key, source_desc)
        _append_to_block(lines, key, body)
        counts[key] = len(body)

    rule_body = _source_body(rules_text, "rules", rules_source)
    markers, _ = find_markers(lines, MIHOMO_RULES_MARKER)
    placed = [(line, _line_rule_type(line)) for line in rule_body]
    if unplaceable_lines(markers, placed):
        log(f"{rules_source} has rule line(s) of no known type, which only a bare "
            f"{MIHOMO_RULES_MARKER!r} can take", level=Level.FATAL)
        return None
    for marker_idx, body in sorted(marker_bodies(markers, placed).items(), reverse=True):
        lines[marker_idx + 1:marker_idx + 1] = body
    counts["rules"] = len(rule_body)

    log(f"merged {counts['proxy-providers']} proxy-provider line(s), "
        f"{counts['proxy-group-filter-anchors']} proxy-group filter anchor(s), "
        f"{counts['proxy-groups']} proxy-group(s), {counts['rule-providers']} rule-provider(s), {counts['rules']} rule(s) "
        f"into mihomo.yaml", level=Level.NOTE)
    return "\n".join(lines) + "\n"


_KEY_RE = re.compile(r"""^ {2}(?:"((?:[^"\\]|\\.)*)"|'([^']*)'|([^\s#:'"][^:]*?))\s*:(?:\s|$)""")
_NAME_RE = re.compile(r"""\{\s*name:\s*(?:"((?:[^"\\]|\\.)*)"|'([^']*)'|([^,}]+?))\s*[,}]""")


def _first_group(match: re.Match[str]) -> str:
    return next(g for g in match.groups() if g is not None)


def _provider_names(lines: list[str]) -> list[str]:
    return [_first_group(m) for line in _content_lines(lines, "rule-providers")
            if (m := _KEY_RE.match(line))]


def _group_names(lines: list[str]) -> list[str]:
    return [_first_group(m) for line in _content_lines(lines, "proxy-groups")
            if (m := _NAME_RE.search(line))]


def _rule_fields(line: str) -> list[str] | None:
    stripped = re.sub(r"\s+#.*$", "", line.strip())
    if not stripped.startswith("-"):
        return None
    return [f.strip() for f in split_top_level_commas(stripped[1:].strip())]


def verify_mihomo_config(content: str) -> list[str]:
    lines = content.splitlines()
    providers, groups = _provider_names(lines), _group_names(lines)
    problems: list[str] = []

    for label, names in (("rule-provider", providers), ("proxy-group", groups)):
        problems += [f"{label} '{name}' is defined more than once"
                     for name in sorted({n for n in names if names.count(n) > 1})]

    known_providers, known_groups = set(providers), set(groups)
    for line in _content_lines(lines, "rules"):
        fields = _rule_fields(line)
        if not fields or len(fields) < 2:
            continue
        rule_type = fields[0].upper()
        if rule_type == "RULE-SET" and fields[1] not in known_providers:
            problems.append(f"RULE-SET references undefined rule-provider '{fields[1]}'")
        idx = 1 if rule_type == "MATCH" else 2
        policy = fields[idx] if idx < len(fields) else ""
        if (policy and policy.lower() not in _RULE_MODIFIERS and policy.upper() not in BUILTIN_POLICIES
                and policy not in known_groups):
            problems.append(f"rule policy '{policy}' is not a defined proxy-group or built-in policy "
                            f"-- check for a typo, a renamed/removed special_groups entry, or one "
                            f"excluded for mihomo via its own 'bridge'")

    problems = sorted(set(problems))
    for problem in problems:
        log(f"mihomo.yaml: {problem}", level=Level.FATAL)
    return problems
