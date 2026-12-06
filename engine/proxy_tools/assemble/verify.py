"""Outbound/policy-group verification for the assemble stage.

A "final" configuration file's rules can reference an outbound (sing-
box) or policy (Surge) by name -- most notably the outbound named on
rules.toml rule blocks' second #comment line, which is meant to match a
settings.json special_groups key. A typo, a renamed/removed
special_groups entry, or one now excluded for this platform via its own
"bridge" (see proxy/groups.py) all produce the same symptom: a rule
pointing at an outbound/policy that doesn't actually exist in the
assembled file. This is caught here, once both halves are merged, since
only at this point do we have the complete picture: the rules
aggregate's references AND proxy/outputs.py's actual emitted
outbounds/policies, side by side.

Also verifies the opposite mistake -- an outbound/policy name defined
more than once (verify_singbox_duplicate_tags(), verify_surge_
duplicate_policies()) -- since sing-box and Surge both resolve a
reference to whichever definition they find first rather than
rejecting the file, so a duplicate silently shadows the other one.

Fatal by design: every check here logs FATAL and its caller
(assemble/pipeline.py's _assemble_surge()/_assemble_singbox()) raises
_VerificationFailed, aborting the run before dist/ is written for that
platform, rather than producing a config with a silently-broken
reference. assemble/pipeline.py calls into this module from main() once both
halves are merged.
"""
from __future__ import annotations

from typing import Any

from ..console import log, Level
from ..converters.surge_shared import param_value


# ===========================================================================
# Outbound/policy-group verification
#
# A "final" configuration file's rules can reference an outbound (sing-
# box) or policy (Surge) by name -- most notably the outbound named on
# rules.toml rule blocks' second #comment line, which is meant to match
# a settings.json special_groups key. A typo, a renamed/removed
# special_groups entry, or one now excluded for this platform via its own
# "bridge" (see proxy/groups.py) all produce the same symptom: a rule
# pointing at an outbound/policy that doesn't actually exist in the
# assembled file. This is caught here, once both halves are merged, since
# only at this point do we have the complete picture: the rules
# aggregate's references AND proxy/outputs.py's actual emitted
# outbounds/policies, side by side.
#
# Fatal by design: a missing reference is a real authoring problem, and
# the assemble stage aborts the run for that platform rather than writing a
# config with a silently-broken route/policy. See the module docstring
# above for the duplicate-name checks (the opposite mistake).
# ===========================================================================

# sing-box's own built-in outbound kinds -- always valid rule/route
# targets even though nothing in proxy/outputs.py or groups.py is
# responsible for emitting them under these exact tags.
_SINGBOX_BUILTIN_OUTBOUNDS = {"direct", "block", "dns-out"}

# Surge policies built into the client itself -- never a [Proxy]/
# [Proxy Group] entry that a config author could be expected to define.
_SURGE_BUILTIN_POLICIES = {"direct", "reject", "reject-tinygif", "reject-drop",
                           "reject-no-drop", "reject-dict", "pass"}


def _singbox_outbound_refs(doc: dict[str, Any]) -> set[str]:
    """Every outbound name doc's route.rules[].outbound, route.final, and
    every selector/urltest outbound's own "default"/"outbounds" reference
    -- i.e. every place a tag has to resolve to an actual outbound."""
    refs: set[str] = set()
    route = doc.get("route")
    if isinstance(route, dict):
        rules = route.get("rules")
        if isinstance(rules, list):
            for rule in rules:
                if isinstance(rule, dict):
                    outbound = rule.get("outbound")
                    if isinstance(outbound, str) and outbound:
                        refs.add(outbound)
        final = route.get("final")
        if isinstance(final, str) and final:
            refs.add(final)

    outbounds = doc.get("outbounds")
    if isinstance(outbounds, list):
        for ob in outbounds:
            if not isinstance(ob, dict) or ob.get("type") not in ("selector", "urltest"):
                continue
            default = ob.get("default")
            if isinstance(default, str) and default:
                refs.add(default)
            members = ob.get("outbounds")
            if isinstance(members, list):
                refs.update(m for m in members if isinstance(m, str) and m)
    return refs


def verify_singbox_duplicate_tags(doc: dict[str, Any]) -> list[str]:
    """Outbound "tag" values that appear more than once among `doc`'s
    "outbounds". sing-box resolves a tag reference to whichever outbound
    happens to be found first, so a duplicate silently shadows the other
    one rather than failing to load -- the same class of authoring
    mistake verify_singbox_policy_groups() catches for a *missing* tag,
    just the opposite direction. Returns the sorted list of duplicated
    names (also logged, one FATAL each) -- empty when every tag is
    unique."""
    outbounds = doc.get("outbounds")
    tags: list[str] = []
    if isinstance(outbounds, list):
        for ob in outbounds:
            if isinstance(ob, dict) and isinstance(ob.get("tag"), str) and ob.get("tag"):
                tags.append(ob["tag"])
    duplicates = sorted({t for t in tags if tags.count(t) > 1})
    for name in duplicates:
        log(f"singbox.json defines outbound tag '{name}' more than once -- sing-box "
            f"resolves a reference to whichever definition it finds first, silently "
            f"shadowing the other(s)", level=Level.FATAL)
    return duplicates


def verify_singbox_policy_groups(doc: dict[str, Any]) -> list[str]:
    """Names referenced as an outbound/route target in `doc` that match
    neither a real "tag" among its own "outbounds" nor a sing-box
    built-in. Returns the sorted list (also logged, one FATAL each) --
    empty when everything resolves."""
    outbounds = doc.get("outbounds")
    known_tags = ({ob.get("tag") for ob in outbounds if isinstance(ob, dict)}
                  if isinstance(outbounds, list) else set())
    # Exact match, not case-insensitive: sing-box compares outbound tags
    # verbatim, so a rule naming "DIRECT" fails on the first connection
    # that reaches it even though "direct" exists.
    missing = sorted(
        ref for ref in _singbox_outbound_refs(doc)
        if ref not in known_tags and ref not in _SINGBOX_BUILTIN_OUTBOUNDS)
    for name in missing:
        log(f"singbox.json references outbound '{name}' that isn't defined among "
            f"'outbounds' -- check for a typo, a renamed/removed special_groups "
            f"entry, or one excluded for singbox via its own 'bridge'",
            level=Level.FATAL)
    return missing


def verify_singbox_blank_outbounds(doc: dict[str, Any]) -> list[str]:
    """`route.rules[]` entries that carry an `outbound` key with an empty
    or non-string value. That is what a rules.toml block without its
    second-line #comment is written as (route_output.py deliberately
    writes the blank rather than guessing a policy). It names no
    outbound, so verify_singbox_policy_groups() cannot see it, and
    sing-box only fails when a connection reaches the rule. Returns one
    description per entry (also logged, FATAL) -- empty when none."""
    route = doc.get("route")
    rules = route.get("rules") if isinstance(route, dict) else None
    problems: list[str] = []
    for i, rule in enumerate(rules if isinstance(rules, list) else []):
        if not isinstance(rule, dict) or "outbound" not in rule:
            continue
        outbound = rule["outbound"]
        if isinstance(outbound, str) and outbound.strip():
            continue
        matched = rule.get("rule_set")
        matched = ", ".join(matched) if isinstance(matched, list) else str(matched or "?")
        problems.append(f"route.rules[{i}] (rule_set: {matched})")
    for problem in problems:
        log(f"singbox.json {problem} has an empty outbound -- a rules.toml block is missing its "
            f"second-line #comment naming the policy group", level=Level.FATAL)
    return problems


def split_top_level_commas(line: str) -> list[str]:
    """Split a Surge `line` on top-level commas, treating anything inside
    "(...)" (a [Rule] line's AND/OR/NOT condition list) or inside a
    double-quoted string (a [Proxy Group] line's quoted, comma-containing
    attribute value, e.g. include-other-group="A, B") as opaque so a
    comma in either isn't mistaken for a field separator."""
    parts: list[str] = []
    current: list[str] = []
    depth = 0
    in_quotes = False
    for ch in line:
        if ch == '"':
            in_quotes = not in_quotes
            current.append(ch)
        elif in_quotes:
            current.append(ch)
        elif ch == "(":
            depth += 1
            current.append(ch)
        elif ch == ")":
            depth = max(0, depth - 1)
            current.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(current))
            current = []
        else:
            current.append(ch)
    parts.append("".join(current))
    return parts


# Trailing modifiers that can follow a Surge rule's policy field -- never
# a policy name themselves, so a match here means "stop, no policy here".
_SURGE_RULE_MODIFIERS = {"no-resolve", "force-remote-dns", "extended-matching",
                         "pre-matching", "dns-failed"}


def _surge_rule_policy(line: str) -> str | None:
    """The policy field of one Surge [Rule] line, e.g. "PROXY" from
    "DOMAIN,example.com,PROXY,no-resolve" or "proxy" from
    "FINAL,proxy,dns-failed". Returns None for anything this heuristic
    can't confidently read as a policy reference (blank/comment/section
    lines, too few fields, or a trailing modifier-only field) -- a miss
    here just means one fewer reference checked, never a false positive.
    """
    stripped = line.strip()
    if not stripped or stripped.startswith("#") or stripped.startswith(";"):
        return None
    if stripped.startswith("[") and stripped.endswith("]"):
        return None
    fields = split_top_level_commas(stripped)
    if len(fields) < 2:
        return None
    rule_type = fields[0].strip().upper()
    idx = 1 if rule_type == "FINAL" else 2
    if idx >= len(fields):
        return None
    candidate = fields[idx].strip()
    if not candidate or "=" in candidate or candidate.lower() in _SURGE_RULE_MODIFIERS:
        return None
    return candidate


def _surge_defined_policies(content: str) -> set[str]:
    """Every [Proxy]/[Proxy Group] entry name defined in `content` -- the
    universe of real Surge policy targets besides the client's built-ins.
    """
    names: set[str] = set()
    section: str | None = None
    for line in content.splitlines():
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            section = stripped
            continue
        if section not in ("[Proxy]", "[Proxy Group]"):
            continue
        if not stripped or stripped.startswith("#") or stripped.startswith(";"):
            continue
        name, sep, _ = stripped.partition("=")
        if sep:
            names.add(name.strip())
    return names


def _surge_referenced_policies(content: str) -> set[str]:
    """Every policy name referenced from `content`'s [Rule] section."""
    refs: set[str] = set()
    in_rule_section = False
    for line in content.splitlines():
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            in_rule_section = stripped == "[Rule]"
            continue
        if not in_rule_section:
            continue
        policy = _surge_rule_policy(line)
        if policy:
            refs.add(policy)
    return refs


def verify_surge_duplicate_policies(content: str) -> list[str]:
    """[Proxy]/[Proxy Group] names that appear more than once in
    `content`. Surge, like sing-box, resolves a name to whichever
    definition it encounters first rather than rejecting the file, so a
    duplicate (most often two special_groups entries that collide after
    truncation/sanitization, or a hand-edited template entry re-adding a
    name proxy/outputs.py already emits) silently shadows the other one.
    Returns the sorted list of duplicated names (also logged, one FATAL
    each) -- empty when every name is unique."""
    names: list[str] = []
    section: str | None = None
    for line in content.splitlines():
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            section = stripped
            continue
        if section not in ("[Proxy]", "[Proxy Group]"):
            continue
        if not stripped or stripped.startswith("#") or stripped.startswith(";"):
            continue
        name, sep, _ = stripped.partition("=")
        if sep:
            names.append(name.strip())
    duplicates = sorted({n for n in names if names.count(n) > 1})
    for name in duplicates:
        log(f"surge.conf defines policy '{name}' more than once (in [Proxy] and/or "
            f"[Proxy Group]) -- Surge resolves a reference to whichever definition "
            f"it finds first, silently shadowing the other(s)", level=Level.FATAL)
    return duplicates


def verify_surge_policy_groups(content: str) -> list[str]:
    """Names referenced as a [Rule] line's policy in `content` that match
    neither a [Proxy]/[Proxy Group] entry actually defined in `content`
    nor a Surge built-in policy. Returns the sorted list (also logged, one
    FATAL each) -- empty when everything resolves."""
    known = _surge_defined_policies(content)
    missing = sorted(
        ref for ref in _surge_referenced_policies(content)
        if ref not in known and ref.lower() not in _SURGE_BUILTIN_POLICIES)
    for name in missing:
        log(f"surge.conf references policy '{name}' in a [Rule] line that isn't "
            f"defined among [Proxy]/[Proxy Group] -- check for a typo, a "
            f"renamed/removed special_groups entry, or one excluded for surge "
            f"via its own 'bridge'", level=Level.FATAL)
    return missing


def verify_surge_blank_policies(content: str) -> list[str]:
    """[Rule] lines whose policy field is present but empty -- a
    `RULE-SET,<url>,` line, which is what a rules.toml block without its
    second-line #comment is written as. _surge_rule_policy() reads an empty
    field as "no policy here", so verify_surge_policy_groups() cannot see
    it, and Surge rejects or misreads the line at load time. Returns the
    offending lines, trimmed (also logged, FATAL) -- empty when none."""
    problems: list[str] = []
    in_rule_section = False
    for line in content.splitlines():
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            in_rule_section = stripped == "[Rule]"
            continue
        if not in_rule_section or not stripped or stripped[0] in "#;":
            continue
        fields = split_top_level_commas(stripped)
        rule_type = fields[0].strip().upper()
        idx = 1 if rule_type == "FINAL" else 2
        if len(fields) > idx and not fields[idx].strip():
            problems.append(stripped if len(stripped) <= 110 else stripped[:107] + "...")
    for problem in problems:
        log(f"surge.conf [Rule] line has an empty policy: {problem} -- a rules.toml block is "
            f"missing its second-line #comment naming the policy group", level=Level.FATAL)
    return problems


def _surge_group_name(line: str) -> str | None:
    """The name of a Surge [Proxy Group] definition line, or None for a
    blank/comment/section line or anything else that isn't one."""
    stripped = line.strip()
    if not stripped or stripped.startswith("#") or stripped.startswith(";"):
        return None
    if stripped.startswith("[") and stripped.endswith("]"):
        return None
    name, sep, _ = stripped.partition("=")
    return name.strip() if sep else None


def verify_surge_include_other_group(content: str) -> tuple[str, list[str]]:
    """Check every [Proxy Group] line's own "include-other-group"
    attribute -- a comma-separated list of OTHER group names it pulls
    members from, e.g. include-other-group="A, B" -- against the same
    [Proxy]/[Proxy Group] universe verify_surge_policy_groups() checks.
    Surge itself never validates this attribute at load time, so a bad
    name in it would otherwise fail silently.

    Mirrors how proxy/groups.py already treats a special group's own
    native member list (see drop_excluded_members()/
    check_unknown_members()): a bad name inside a multi-name list is
    dropped individually, with a WARNING, keeping whatever's left. Only
    a group left with NOTHING left to include from -- whether it only
    ever named one bad group, or every name in its list was bad -- gets
    the same treatment as a [Rule] miss: returned in `missing` so the
    caller aborts the build, since a totally-empty include-other-group
    makes that group meaningless.

    Returns `(content, missing)`: `content` with dropped names removed
    from any include-other-group value that still has something left
    afterward, and `missing`, the sorted list of "<group>
    (include-other-group)" labels for the ones with nothing left (also
    logged, one FATAL each)."""
    known = _surge_defined_policies(content)
    missing: list[str] = []
    in_group_section = False
    out_lines: list[str] = []
    for line in content.splitlines():
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            in_group_section = stripped == "[Proxy Group]"
            out_lines.append(line)
            continue

        group_name = _surge_group_name(line) if in_group_section else None
        if group_name is None:
            out_lines.append(line)
            continue

        fields = split_top_level_commas(line)
        rewritten = False
        emptied = False
        for i, field in enumerate(fields):
            key, sep, value = field.partition("=")
            if not sep or key.strip() != "include-other-group":
                continue
            value = value.strip()
            quoted = len(value) >= 2 and value[0] == value[-1] == '"'
            raw = value[1:-1] if quoted else value
            names = [n.strip() for n in raw.split(",") if n.strip()]
            dropped = [n for n in names if n not in known]
            if not dropped:
                continue
            log(f"surge [Proxy Group] '{group_name}': dropping "
                f"include-other-group name(s) {dropped!r} -- not defined "
                f"among [Proxy]/[Proxy Group] -- check for a typo, a "
                f"renamed/removed special_groups entry, or one excluded for "
                f"surge via its own 'bridge'", level=Level.WARNING)
            kept = [n for n in names if n in known]
            if not kept:
                emptied = True
                break
            fields[i] = f"{key.strip()}={param_value(','.join(kept))}"
            rewritten = True

        if emptied:
            missing.append(f"{group_name} (include-other-group)")
            out_lines.append(line)
        elif rewritten:
            out_lines.append(", ".join(f.strip() for f in fields))
        else:
            out_lines.append(line)

    for label in missing:
        log(f"surge.conf's [Proxy Group] '{label.split(' (')[0]}' has no valid "
            f"name left in 'include-other-group' -- check for a typo, a "
            f"renamed/removed special_groups entry, or one excluded for surge "
            f"via its own 'bridge'", level=Level.FATAL)

    new_content = "\n".join(out_lines)
    if content.endswith("\n") and not new_content.endswith("\n"):
        new_content += "\n"
    return new_content, sorted(missing)


