"""rules/rules.toml parsing.

rules.toml is a TOML document: one `[[groups]]` array-of-tables entry per
rule group, in file order (TOML preserves array order). One group, fully
annotated:

    [[groups]]
    name = "china"                  # -> output file stem (china_domain.srs,
                                     #    china_domain.conf, ... one rule-set
                                     #    per rule type -- see rule_types.py)
                                     #    and the tag/rule-set name generally.
    proxy = "direct"                # -> the group's routing outbound
                                     #    (the `direct` sentinel; any other
                                     #    string is a policy-group name)
    no-resolve-ip = true            # -> a bare flag, in effect for every
                                     #    platform's aggregate (see below)

    [groups.singbox]                # -> flags scoped to one platform's
    rule-set-no-domain = true       #    aggregate only
    [groups.surge]
    rule-set-no-domain = true
    [groups.mihomo]
    rule-files-only = true

    [[groups.sources]]              # -> one source per [[groups.sources]]
    url = "https://.../cn.json"     #    table, in file order
    note = "中国 IP 地址段"          #    human annotation only, kept for
                                     #    logging, never fetched

`name` is required (non-empty string) and becomes the group's slug/tag.
`proxy` is optional and becomes the outbound; a group without one gets
`""` and, if it reaches an aggregate, an E102 preflight finding.

Any other boolean key directly on a `[[groups]]` table (besides `name`,
`proxy` and `sources`) is a *global* flag, in effect for every platform's
aggregate. `[groups.singbox]` / `[groups.surge]` / `[groups.mihomo]` are
the per-platform flag tables -- each `true`-valued key there is a flag
scoped to that one platform's aggregate only. A flag set to `false`, or
simply absent, is not in effect. A flag key with a non-boolean value is a
rules.toml error (ValueError).

Recognised flags (an unrecognised one is simply carried along without
effect, for forward-compat):

    rule-files-only    still fetched, merged and written to
                        surge/singbox/mihomo/source exactly like any other
                        group, but left OUT of the aggregate route
                        config(s) it applies to -- see
                        write_route_configs() in route_output.py. That's
                        for a group a template wires in by hand instead,
                        via a `{group_<file>}` placeholder (see
                        assemble/build.py) -- aggregating it too would
                        duplicate it. Also skips the no-outbound WARNING
                        below for whichever aggregate(s) it's excluded
                        from.
    rule-set-no-process the group's `_process` rule-set, if it has one, is
                        left out of the aggregate(s) it applies to; its
                        other rule-sets still go in.
    rule-set-no-domain  likewise for its `_domain` rule-set.
    rule-set-no-ip      likewise for its `_ip` rule-set.
    no-resolve          appended, in this order when several apply, to
    dns-failed          each generated Surge/mihomo `RULE-SET` rule for
    reject              the group -- see RULE_TRAILING_PARAMETERS and
    pre-matching        trailing_parameters() below. Bare (e.g.
                        `no-resolve = true`), one of these applies to
                        every `RULE-SET` line the group generates;
                        suffixed with `-process`/`-domain`/`-ip` (e.g.
                        `no-resolve-ip = true`, `reject-domain = true`),
                        it applies only to the line of that one effective
                        type instead.

The platform scope (`[groups.singbox]`/`[groups.surge]`/`[groups.mihomo]`)
and the effective-type suffix (`-process`/`-domain`/`-ip`) are independent
and combine freely -- e.g. `rule-set-no-domain = true` under
`[groups.surge]` excludes the group's `_domain` rule-set from surge.conf's
aggregate only; mihomo.yaml's and singbox.json's aggregates for the same
group are unaffected.

A `[[groups.sources]]` table's `url` is required: either an http(s) URL
(GitHub/GitLab `blob` page URLs are rewritten to their raw equivalent by
to_raw_url()) or a project-root-relative path such as
`rules/custom/devtools.json`. Its optional `note` is a human annotation
only -- kept for logging, stripped before fetching, never itself fetched.
Internally it is folded into the single-string `"<url>#<note>"` form (see
_format_source_entry()) that split_url_annotation(), to_raw_url() and
every other consumer already expect, so nothing downstream of parsing
needs to know rules.toml keeps url and note as separate fields.
"""
from __future__ import annotations

import re
import tomllib

from ..platforms import PLATFORMS


# ---------------------------------------------------------------------------
# rules/rules.toml parsing
# ---------------------------------------------------------------------------

_PLATFORM_KEYS = PLATFORMS
_RESERVED_GROUP_KEYS = frozenset({"name", "proxy", "sources", *_PLATFORM_KEYS})


class RuleGroup:
    """One `[[groups]]` entry from rules.toml."""

    __slots__ = ("name", "outbound", "urls", "flags", "line", "outbound_line")

    def __init__(self, name: str, line: int = 0):
        self.name = name
        self.outbound = ""
        self.urls = []
        # 1-based rules.toml line numbers of the group's `[[groups]]`
        # header and of its `proxy = ...` line (0 when there is none).
        # Diagnostics only: they let a message point at the exact line to
        # edit. Best-effort -- found by a light line-oriented scan
        # alongside the real TOML parse in parse_rules_file(), since
        # tomllib itself carries no source positions.
        self.line = line
        self.outbound_line = 0
        # Set by parse_rules_file() from the group's own boolean keys and
        # its [groups.singbox]/[groups.surge]/[groups.mihomo] tables -- see
        # the module docstring. flags[platform] is the set of flag names
        # (e.g. RULE_FILES_ONLY_FLAG) in effect for that platform's
        # aggregate.
        self.flags = {platform: frozenset() for platform in _PLATFORM_KEYS}

    def __repr__(self):
        return (f"RuleGroup({self.name!r}, outbound={self.outbound!r}, "
                f"{len(self.urls)} source(s), flags={self.flags!r})")


# Recognised header flags -- see the module docstring. An unrecognised
# flag word is simply carried in RuleGroup.flags without effect, so a
# new flag needs no parser change here, only a consumer.
RULE_FILES_ONLY_FLAG = "rule-files-only"
RULE_SET_NO_IP_FLAG = "rule-set-no-ip"
RULE_SET_NO_DOMAIN_FLAG = "rule-set-no-domain"
RULE_SET_NO_PROCESS_FLAG = "rule-set-no-process"
RULE_TRAILING_PARAMETERS = (
    ("no-resolve", "no-resolve"),
    ("dns-failed", "dns-failed"),
    ("reject", "REJECT"),
    ("pre-matching", "pre-matching"),
)

# The same three spellings rule_types.PROCESS/DOMAIN/IP use ("process",
# "domain", "ip"), so a RULE_TRAILING_PARAMETERS flag scoped to one
# effective type is just "<flag>-<rule_type>" -- see trailing_parameters()
# below. Not imported from rule_types.py to avoid the dependency; callers
# already have the right spelling in hand (a RuleSet.rule_type).
RULE_TYPE_SUFFIXES = ("process", "domain", "ip")


def trailing_parameters(flags, rule_type: str) -> tuple[str, ...]:
    """The RULE_TRAILING_PARAMETERS outputs in effect for one generated
    `RULE-SET` line of `rule_type` (one of RULE_TYPE_SUFFIXES --
    rule_types.PROCESS/DOMAIN/IP), given a group's flags for one platform
    (RuleGroup.flags[platform]).

    A RULE_TRAILING_PARAMETERS flag is in effect for `rule_type` if either
    its bare form or its `<flag>-<rule_type>` suffixed form is present in
    `flags` -- e.g. for rule_type "domain", both "no-resolve" and
    "no-resolve-domain" trigger it, but "no-resolve-ip" does not. Returned
    in RULE_TRAILING_PARAMETERS order; a group naming both the bare and
    the suffixed form for the same rule_type still gets the output once.
    """
    return tuple(
        output for flag, output in RULE_TRAILING_PARAMETERS
        if flag in flags or f"{flag}-{rule_type}" in flags
    )


def _flag_names(table: dict, *, where: str) -> set[str]:
    """The `true`-valued boolean keys of a flags table -- a `[[groups]]`
    entry itself (for its global flags) or one of its per-platform
    `[groups.<platform>]` sub-tables. A non-boolean value for one of these
    keys is a rules.toml error: a flag is either on or off, there is no
    other meaningful value."""
    names = set()
    for key, value in table.items():
        if key in _RESERVED_GROUP_KEYS:
            continue
        if not isinstance(value, bool):
            raise ValueError(f"{where}: flag '{key}' must be true/false, got {value!r}")
        if value:
            names.add(key)
    return names


def _parse_group(group: dict, *, index: int) -> RuleGroup:
    if not isinstance(group, dict):
        raise ValueError(f"groups[{index}] must be a table")

    name = group.get("name")
    if not isinstance(name, str) or not name.strip():
        raise ValueError(f"groups[{index}] has no (non-empty) 'name'")
    where = f"groups[{index}] ({name!r})"

    proxy = group.get("proxy", "")
    if proxy is not None and not isinstance(proxy, str):
        raise ValueError(f"{where}: 'proxy' must be a string")

    rule_group = RuleGroup(name)
    rule_group.outbound = proxy or ""

    global_flags = _flag_names(group, where=where)
    for platform in _PLATFORM_KEYS:
        platform_table = group.get(platform, {})
        if not isinstance(platform_table, dict):
            raise ValueError(f"{where}: '{platform}' must be a table ([groups.{platform}])")
        platform_flags = _flag_names(platform_table, where=f"{where}.{platform}")
        rule_group.flags[platform] = frozenset(global_flags | platform_flags)

    sources = group.get("sources", [])
    if not isinstance(sources, list):
        raise ValueError(f"{where}: 'sources' must be an array of tables ([[groups.sources]])")
    for j, source in enumerate(sources):
        url = source.get("url") if isinstance(source, dict) else None
        if not isinstance(url, str) or not url.strip():
            raise ValueError(f"{where}.sources[{j}] needs a non-empty 'url'")
        note = source.get("note")
        if note is not None and not isinstance(note, str):
            raise ValueError(f"{where}.sources[{j}]: 'note' must be a string")
        rule_group.urls.append(_format_source_entry(url.strip(), note))

    return rule_group


def _format_source_entry(url: str, note: str | None) -> str:
    """Fold a rules.toml `{url, note}` source table back into the single
    string form every downstream consumer (split_url_annotation(),
    to_raw_url(), fetch_source(), ...) already expects: `<url>`, or
    `<url>#<note>` when `note` is a non-empty string. `note` is a human
    annotation only, kept for logging and stripped before fetching -- see
    split_url_annotation(). Any `#...` fragment already present in `url`
    itself becomes the annotation when `note` is absent, rather than being
    kept as a literal (meaningless, for these sources) URL fragment."""
    base, _, existing = url.partition("#")
    label = note.strip() if note and note.strip() else existing.strip()
    return f"{base}#{label}" if label else base


def parse_rules_file(text: str) -> list:
    """Parse rules.toml into an ordered list of RuleGroup -- see the
    module docstring for the format. Raises ValueError for malformed TOML
    or a group that doesn't fit the shape above (missing/blank 'name', a
    non-boolean flag, a source with no 'url', ...)."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        raise ValueError(f"invalid TOML: {e}") from e

    groups = data.get("groups", [])
    if not isinstance(groups, list):
        raise ValueError("'groups' must be an array of tables ([[groups]])")

    rule_groups = [_parse_group(group, index=i) for i, group in enumerate(groups)]
    _annotate_line_numbers(text, rule_groups)
    return rule_groups


_GROUP_HEADER_RE = re.compile(r'^\[\[\s*groups\s*\]\]')
_PROXY_LINE_RE = re.compile(r'^proxy\s*=')


def _annotate_line_numbers(text: str, rule_groups: list) -> None:
    """Best-effort RuleGroup.line/outbound_line for diagnostics
    (preflight/lint.py, refs.py): the line of each `[[groups]]` header,
    and of the first `proxy = ...` line that follows it, matched up with
    `rule_groups` by order of appearance -- TOML array-of-tables order
    always matches source order, so the Nth `[[groups]]` header in the
    text is always rule_groups[N]. This is a plain line-oriented scan
    alongside the real parse in parse_rules_file() above, not a second
    parser; a group left unmatched for any reason (should not happen for
    text that just parsed successfully) simply keeps line/outbound_line
    at 0, same as a group with no outbound."""
    group_index = -1
    for lineno, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.strip()
        if _GROUP_HEADER_RE.match(line):
            group_index += 1
            if 0 <= group_index < len(rule_groups):
                rule_groups[group_index].line = lineno
            continue
        if 0 <= group_index < len(rule_groups):
            rule_group = rule_groups[group_index]
            if not rule_group.outbound_line and _PROXY_LINE_RE.match(line):
                rule_group.outbound_line = lineno


_UNSAFE_FILENAME_CHARS = re.compile(r'[\\/:*?"<>|]+')


def slugify_filename(name: str) -> str:
    """Turn a group name into a safe file stem. Only genuinely unsafe
    characters are replaced; everything else, non-ASCII included, is kept
    so the output name still matches what's in rules.toml."""
    cleaned = _UNSAFE_FILENAME_CHARS.sub("-", name).strip().strip(".")
    cleaned = re.sub(r"\s+", "-", cleaned)
    return cleaned or "unnamed"


def split_url_annotation(entry: str):
    """Split a source entry into (url_or_path, annotation). A trailing
    `#label` is human annotation only -- stripped before fetching, kept
    for logging. Applies uniformly to http(s) URLs and local
    project-root-relative paths alike, since rules.toml's `note` field is
    folded into this exact form by _format_source_entry() regardless of
    which kind of source it annotates."""
    url, _, annotation = entry.partition("#")
    return url.strip(), annotation.strip()


_GITHUB_BLOB_RE = re.compile(r"^https://github\.com/([^/]+)/([^/]+)/blob/(.+)$")
_GITLAB_BLOB_RE = re.compile(r"^(https://gitlab\.com/.+?)/-/blob/(.+)$")


def to_raw_url(url: str) -> str:
    """Rewrite a GitHub/GitLab 'blob' page URL into its raw equivalent.
    Anything that doesn't match is returned unchanged."""
    m = _GITHUB_BLOB_RE.match(url)
    if m:
        owner, repo, rest = m.groups()
        return f"https://raw.githubusercontent.com/{owner}/{repo}/{rest}"
    m = _GITLAB_BLOB_RE.match(url)
    if m:
        base, rest = m.groups()
        return f"{base}/-/raw/{rest}"
    return url
