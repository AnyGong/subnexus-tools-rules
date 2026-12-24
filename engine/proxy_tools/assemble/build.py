"""Building the two merged configs for the assemble stage: substituting
`{group_<file>}` placeholders in the surge template, then splicing the
generated proxy/rules content into each template at its own markers
(surge.conf; the rules marker may be typed, see markers.py) or into its
"outbounds"/"route" (singbox.json, whose "route.rules" takes the same
markers as strings).

assemble/pipeline.py calls build_surge_config() and build_singbox_config()
from main() and writes their results.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .markers import find_markers, marker_bodies, missing_markers, unplaceable_lines
from ..console import log, Level, Phase
from ..file_io import RULES_FETCH_TIMEOUT_SECONDS, load_rules_text, parse_json, read_json, read_text
from ..paths import SETTINGS_CONFIG
from ..rules.cdn import (CDN_BASE_URL_DEFAULT, aggregate_url, make_ref_rewriter,
                         resolve_cdn_base_url_ref)
from ..rules.initial_path import load_singbox_rule_set_initial_path
from ..rules.rule_types import RULE_TYPES

SURGE_PROXY_MARKER = "#import proxy"
SURGE_RULES_MARKER = "#import rules"


def rules_aggregate_fallback_url(filename: str, rules_source_dir: Path) -> str:
    """Remote fallback for one rules aggregate (surge.conf, singbox.json,
    mihomo.yaml), for load_rules_text(): it only fetches this when
    `rules_source_dir` doesn't exist -- fresh every run, never cached to
    disk. The aggregates stay flat at the published root, at the ref
    settings.json's 'rules_cdn_ref' selects (cdn.aggregate_url()). Resolved
    lazily so the usual local-directory case does no tag lookup at all."""
    if rules_source_dir.is_dir():
        return ""  # load_rules_text() reads the local file; this is never fetched
    return aggregate_url(filename, SETTINGS_CONFIG, RULES_FETCH_TIMEOUT_SECONDS)


# ===========================================================================
# `{group_<file>}` template placeholders
#
# A rules.toml group marked `rule-files-only = true` (see rules/rules_file.py)
# still gets its own surge/singbox/mihomo/source files written, but is
# left out of the aggregate route configs -- because a template wires it
# in by hand instead, with a `{group_<file>}` placeholder wherever that
# file's URL belongs. `<file>` is the exact generated file name,
# extension included (`lan_domain.srs`, `lan_ip.srs`, ...); the extension
# picks which of the
# per-group output kinds it names (singbox/surge/mihomo/source -- see
# write_outputs() in rules/build.py), and the URL produced is exactly
# the shape write_route_configs() gives that same file:
# `<cdn_base_url>/<kind>/<file>`. templates/mihomo.yaml uses the same
# placeholders (`{group_lan_domain.mrs}`, `{group_lan_ip.mrs}`,
# `{group_lan_process.yaml}` for a process rule-set's classical
# rule-provider).
#
# Substitution happens on the raw template TEXT, before singbox.json's
# JSON is parsed -- a placeholder only ever appears inside a JSON string
# value there, so a plain text replace leaves the surrounding quoting
# untouched.
# ===========================================================================

_GROUP_PLACEHOLDER_RE = re.compile(r"\{group_([^{}]+)\}")

# Extension -> the output subdirectory write_outputs() (rules/build.py)
# writes that kind of per-group file into. "yaml" is a process rule-set's
# classical mihomo rule-provider (mihomo/<tag>.yaml) -- mrs has no process
# behavior, see doc_to_mihomo_variants() in rules/formats.py.
GROUP_EXT_SUBDIRS = {
    "srs": "singbox",
    "conf": "surge",
    "json": "source",
    "mrs": "mihomo",
    "yaml": "mihomo",
}


def _resolve_group_base_url() -> str:
    """Fallback CDN base URL for `{group_<file>}` substitutions, used only
    when no explicit --cdn-base-url reaches this run (see
    substitute_group_placeholders()'s cdn_base_url parameter) -- e.g. a
    local `assemble` invocation with no CI/pipeline coordinating
    it. CDN_BASE_URL_DEFAULT (the same default the rules pipeline
    publishes to), with its ref resolved exactly as
    cdn.resolve_cdn_base_url_ref() resolves any other
    cdn_base_url -- settings.json's 'rules_cdn_ref' says "main" or "tag",
    same switch and same sole authority as everywhere else this run
    decides a ref; a failed 'tag' lookup best-effort falls back to '@main'
    and logs a WARNING, same as build_singbox_config() does for the
    aggregate rule_set entries it merges in.

    NOTE: independently re-deriving "the latest tag" here only coincides
    with a coordinated run's actual tag (e.g. CI's rules_build output) by
    chance -- there is no synchronization between this lookup and
    whatever tag another stage already committed to. Always prefer
    passing that tag in explicitly via cdn_base_url instead of relying on
    this fallback in any run where a specific tag matters."""
    return resolve_cdn_base_url_ref(CDN_BASE_URL_DEFAULT, SETTINGS_CONFIG,
                                    RULES_FETCH_TIMEOUT_SECONDS, phase=Phase.PUBLISH)


def rules_aggregate_retarget(text: str | None, cdn_base_url: str | None) -> str | None:
    """`text` (a loaded rules aggregate, or None) with its rules-repo URLs'
    ref moved onto the one 'rules_cdn_ref' selects -- see
    cdn.make_ref_rewriter()."""
    if not text:
        return text
    return make_ref_rewriter(cdn_base_url, SETTINGS_CONFIG, RULES_FETCH_TIMEOUT_SECONDS)(text)


def substitute_group_placeholders(text: str, rules_source_dir: Path,
                                   template_desc: str,
                                   cdn_base_url: str | None = None) -> tuple[str | None, str | None]:
    """Replace every `{group_<file>}` in `text` with the CDN URL for that
    generated rule-set file. Returns (substituted_text, None) on success,
    or (None, error_message) the moment any placeholder can't be honored --
    an unrecognised extension, or a `<file>` that this build didn't
    actually produce at `rules_source_dir/<kind>/<file>`. There's nothing
    safe to fall back to for a reference the template author didn't
    expect to fail, so this is fatal rather than best-effort, same tier as
    an unreadable/malformed template. No placeholders at all is a no-op.

    `cdn_base_url`, when given, is used verbatim as the base for every
    substitution -- no resolution attempted, trusting the caller (e.g. a
    coordinated run that already knows the exact tag another stage
    published this run under). Omitted or None falls back to
    _resolve_group_base_url()'s own best-effort, independent resolution --
    fine for a standalone local run, but see that function's docstring
    for why it's not a substitute for passing the real tag in explicitly
    wherever one is available.
    """
    if "{group_" not in text:
        return text, None

    base_url = cdn_base_url
    result = text
    for m in _GROUP_PLACEHOLDER_RE.finditer(text):
        filename = m.group(1)
        placeholder = m.group(0)
        if "." not in filename:
            return None, (f"{template_desc}: '{placeholder}' has no file extension -- "
                          f"expected e.g. '{{group_{filename}.srs}}'")
        ext = filename.rsplit(".", 1)[-1].lower()
        subdir = GROUP_EXT_SUBDIRS.get(ext)
        if subdir is None:
            return None, (f"{template_desc}: '{placeholder}' has an unsupported extension "
                          f"'.{ext}' -- expected one of: "
                          f"{', '.join('.' + e for e in sorted(GROUP_EXT_SUBDIRS))}")
        if not rules_source_dir.is_dir():
            return None, (f"{template_desc}: can't verify '{placeholder}' -- {rules_source_dir} "
                          f"doesn't exist locally (run the rules stage first)")
        on_disk = rules_source_dir / subdir / filename
        if not on_disk.is_file():
            return None, (f"{template_desc}: '{placeholder}' does not exist -- expected {on_disk} "
                          f"(check rules.toml for a typo'd/removed block name, or that it was "
                          f"actually built)")
        if base_url is None:
            base_url = _resolve_group_base_url()
        result = result.replace(placeholder, f"{base_url}/{subdir}/{filename}")

    return result, None


# ===========================================================================
# Surge: template + its two markers
# ===========================================================================

def _surge_line_rule_type(line: str) -> str | None:
    """The kind of a generated `RULE-SET,<url>/<slug>_<kind>.conf,...` line,
    None when it is not one."""
    fields = line.split(",", 2)
    if len(fields) < 2 or fields[0].strip().upper() != "RULE-SET":
        return None
    stem = urlsplit(fields[1].strip()).path.rsplit("/", 1)[-1].removesuffix(".conf")
    kind = stem.rpartition("_")[2]
    return kind if kind in RULE_TYPES else None


def build_surge_config(template_path: Path, proxy_conf: Path, rules_source_dir: Path,
                       cdn_base_url: str | None = None) -> str | None:
    """The template's content with each source spliced in directly below
    its own marker line(s).

    Every marker is kept, and everything else -- before, between and
    after them -- is preserved verbatim in its original position. The proxy
    marker and the rules markers may appear in either order. The rules
    marker is bare or typed per rule kind (see markers.py).

    A missing or empty source contributes nothing at its marker. Only an
    unreadable template, or one missing a marker or with a bad one, is
    fatal: there is nothing safe to insert relative to in that case.

    `cdn_base_url` is forwarded to substitute_group_placeholders() -- see
    its docstring.
    """
    template_text = read_text(template_path)
    if template_text is None:
        log("cannot build surge.conf without a readable template", level=Level.FATAL)
        return None

    template_text, placeholder_err = substitute_group_placeholders(
        template_text, rules_source_dir, str(template_path), cdn_base_url=cdn_base_url)
    if placeholder_err:
        log(placeholder_err, level=Level.FATAL)
        return None

    lines = template_text.splitlines()

    proxy_idx = next((i for i, line in enumerate(lines) if line.strip() == SURGE_PROXY_MARKER), None)
    rules_markers, marker_problems = find_markers(lines, SURGE_RULES_MARKER)
    if marker_problems:
        log(f"{template_path}: {'; '.join(marker_problems)}", level=Level.FATAL)
        return None
    missing = ([repr(SURGE_PROXY_MARKER)] if proxy_idx is None else []) + missing_markers(
        SURGE_RULES_MARKER, rules_markers)
    if missing:
        log(f"{template_path} is missing {' and '.join(missing)} marker line(s) -- "
            f"don't know where to insert generated content", level=Level.FATAL)
        return None

    rules_text, rules_source = load_rules_text(
        rules_source_dir, "surge.conf", rules_aggregate_fallback_url("surge.conf", rules_source_dir))
    rules_text = rules_aggregate_retarget(rules_text, cdn_base_url)

    def block_or_empty(label: str, text: str | None, source_desc: str) -> str:
        if text is None:
            log(f"skipping '{label}' content in surge.conf ({source_desc} "
                f"missing/unreadable)", level=Level.ERROR)
            return ""
        text = text.strip("\n")
        if not text:
            log(f"{source_desc} is empty -- nothing to insert for '{label}'",
                level=Level.WARNING)
        return text

    proxy_body = block_or_empty("proxy", read_text(proxy_conf), str(proxy_conf))
    rules_body = block_or_empty("rules", rules_text, rules_source)
    if not proxy_body and not rules_body:
        log("neither proxy nor rules surge.conf had any usable content -- "
            "both marker sections will be left empty", level=Level.WARNING)

    placed = [(line, _surge_line_rule_type(line)) for line in rules_body.split("\n") if line.strip()]
    if unplaceable_lines(rules_markers, placed):
        log(f"{rules_source} has rule line(s) of no known type, which only a bare "
            f"{SURGE_RULES_MARKER!r} can take", level=Level.FATAL)
        return None
    inserts = {proxy_idx: proxy_body.split("\n") if proxy_body else [],
               **marker_bodies(rules_markers, placed)}

    # One pass, splicing each marker's block in below its own line; every
    # other line is carried over as-is.
    result_lines: list[str] = []
    prev = 0
    for idx in sorted(inserts):
        result_lines.extend(lines[prev:idx + 1])  # up through this marker line
        body = inserts[idx]
        if body:
            result_lines.append("")
            result_lines.extend(body)
        prev = idx + 1
    result_lines.extend(lines[prev:])

    proxy_line_count = len(proxy_body.splitlines()) if proxy_body else 0
    rules_line_count = len(rules_body.splitlines()) if rules_body else 0
    log(f"merged {proxy_line_count} proxy line(s), {rules_line_count} rule line(s) "
        f"into surge.conf", level=Level.NOTE)
    return "\n".join(result_lines) + "\n"


# ===========================================================================
# sing-box: "outbounds" / "route.rules" / "route.rule_set"
# ===========================================================================

SINGBOX_RULES_MARKER = "#import rules"


def _singbox_rule_type(rule: Any) -> str | None:
    """The kind of a generated `{"rule_set": ["<slug>_<kind>"], ...}` route
    rule, None when it is not one."""
    tags = rule.get("rule_set") if isinstance(rule, dict) else None
    if not isinstance(tags, list) or len(tags) != 1 or not isinstance(tags[0], str):
        return None
    kind = tags[0].rpartition("_")[2]
    return kind if kind in RULE_TYPES else None


def _place_singbox_rules(template_rules: list[Any], generated: list[Any],
                         template_path: Path, rules_source: str) -> list[Any] | None:
    """The template's "route.rules" with the generated rules at its marker
    strings (see markers.py), or appended when it has none. A marker is
    replaced, never kept: sing-box rejects a string among its rules, so any
    other string is fatal too. None on a fatal problem, already logged."""
    lines = [rule if isinstance(rule, str) else "" for rule in template_rules]
    markers, problems = find_markers(lines, SINGBOX_RULES_MARKER)
    if not problems:
        placeholders = set(markers.values())
        problems = [f"{rule!r} in 'route.rules' is neither a rule object nor a rules marker"
                    for i, rule in enumerate(template_rules)
                    if isinstance(rule, str) and i not in placeholders]
    if problems:
        log(f"{template_path}: {'; '.join(problems)}", level=Level.FATAL)
        return None
    if not markers:
        return template_rules + generated

    missing = missing_markers(SINGBOX_RULES_MARKER, markers)
    if missing:
        log(f"{template_path} is missing {' and '.join(missing)} marker string(s) in "
            f"'route.rules' -- don't know where to insert generated content", level=Level.FATAL)
        return None
    placed = [(rule, _singbox_rule_type(rule)) for rule in generated]
    if unplaceable_lines(markers, placed):
        log(f"{rules_source} has route rule(s) of no known type, which only a bare "
            f"{SINGBOX_RULES_MARKER!r} can take", level=Level.FATAL)
        return None
    bodies = marker_bodies(markers, placed)
    return [out for i, rule in enumerate(template_rules) for out in bodies.get(i, [rule])]


def build_singbox_config(template_path: Path, proxy_singbox: Path,
                         rules_source_dir: Path,
                         cdn_base_url: str | None = None) -> dict[str, Any] | None:
    """The template's JSON object with the proxy outbounds appended to
    "outbounds" and the rules aggregate's route entries added to
    "route.rules"/"route.rule_set". Existing entries keep their original
    order; a missing key is created empty. What is added goes after them,
    except that "route.rules" may name its own places with marker strings
    (see _place_singbox_rules()).

    A missing or unreadable SOURCE is an ERROR contributing nothing. A
    missing/unparseable template, or one where any of those four keys is
    present but the wrong JSON type, is fatal -- a broken template, not a
    missing build artifact.

    `cdn_base_url`, when given, is forwarded to
    substitute_group_placeholders() and also used verbatim (no
    independent resolution) to patch up any leftover '@main/' rule_set
    URL merged in from the rules aggregate -- see both docstrings.
    """
    template_text = read_text(template_path)
    if template_text is not None:
        template_text, placeholder_err = substitute_group_placeholders(
            template_text, rules_source_dir, str(template_path), cdn_base_url=cdn_base_url)
        if placeholder_err:
            log(placeholder_err, level=Level.FATAL)
            return None
    template = parse_json(template_text, str(template_path))
    if template is None:
        log("cannot build singbox.json without a readable/parseable template",
            level=Level.FATAL)
        return None
    if not isinstance(template, dict):
        log(f"{template_path} does not contain a JSON object at its top level",
            level=Level.FATAL)
        return None

    outbounds = template.get("outbounds", [])
    if not isinstance(outbounds, list):
        log(f"{template_path}'s 'outbounds' is not a JSON array -- refusing "
            f"to merge into it", level=Level.FATAL)
        return None

    route = template.get("route", {})
    if not isinstance(route, dict):
        log(f"{template_path}'s 'route' is not a JSON object -- refusing to "
            f"merge into it", level=Level.FATAL)
        return None

    route_rules = route.get("rules", [])
    if not isinstance(route_rules, list):
        log(f"{template_path}'s 'route.rules' is not a JSON array -- "
            f"refusing to merge into it", level=Level.FATAL)
        return None

    route_rule_set = route.get("rule_set", [])
    if not isinstance(route_rule_set, list):
        log(f"{template_path}'s 'route.rule_set' is not a JSON array -- "
            f"refusing to merge into it", level=Level.FATAL)
        return None

    proxy_data = read_json(proxy_singbox)
    if proxy_data is None:
        log(f"no outbounds merged from {proxy_singbox} (missing/unreadable)",
            level=Level.ERROR)
        proxy_outbounds: list[Any] = []
    elif not isinstance(proxy_data, list):
        log(f"{proxy_singbox} does not contain a JSON array; skipping its "
            f"outbounds", level=Level.ERROR)
        proxy_outbounds = []
    else:
        proxy_outbounds = proxy_data

    rules_text, rules_source = load_rules_text(
        rules_source_dir, "singbox.json", rules_aggregate_fallback_url("singbox.json", rules_source_dir))
    rules_data = parse_json(rules_text, rules_source)
    if rules_data is None:
        log(f"no route rules merged from {rules_source} (missing/unreadable/unparseable)",
            level=Level.ERROR)
        rules_rules: list[Any] = []
        rules_rule_set: list[Any] = []
    elif not isinstance(rules_data, dict) or not isinstance(rules_data.get("route"), dict):
        log(f"{rules_source} does not look like "
            f"{{'route': {{'rules': [...], 'rule_set': [...]}}}}; skipping "
            f"its content", level=Level.ERROR)
        rules_rules, rules_rule_set = [], []
    else:
        rules_route = rules_data["route"]
        rules_rules = rules_route.get("rules")
        if not isinstance(rules_rules, list):
            rules_rules = []
        rules_rule_set = rules_route.get("rule_set")
        if not isinstance(rules_rule_set, list):
            rules_rule_set = []

    merged_rules = _place_singbox_rules(route_rules, rules_rules, template_path, rules_source)
    if merged_rules is None:
        return None

    initial_path_prefix = load_singbox_rule_set_initial_path(SETTINGS_CONFIG)
    combined_rule_sets = route_rule_set + rules_rule_set

    # settings.json's 'rules_cdn_ref' is authoritative for the ref of every
    # rules-repo rule_set URL merged in from the aggregate (or the
    # template): a stale one is moved onto the decided ref in both
    # directions -- '@main/' -> tag in "tag" mode, a release tag ->
    # '@main/' in "main" mode (a pulled/older snapshot's URLs carry
    # whatever ref its publisher used). See cdn.make_ref_rewriter().
    rewrite_ref = make_ref_rewriter(cdn_base_url, SETTINGS_CONFIG, RULES_FETCH_TIMEOUT_SECONDS)

    for entry in combined_rule_sets:
        if not isinstance(entry, dict):
            continue
        tag = entry.get("tag")
        if not tag:
            continue
        if isinstance(entry.get("url"), str):
            entry["url"] = rewrite_ref(entry["url"])
        if initial_path_prefix:
            entry["initial_path"] = f"{initial_path_prefix}{tag}.srs"
        else:
            entry.pop("initial_path", None)

    merged = dict(template)
    merged["outbounds"] = outbounds + proxy_outbounds
    merged["route"] = {
        **route,
        "rules": merged_rules,
        "rule_set": combined_rule_sets,
    }

    log(f"merged {len(proxy_outbounds)} outbound(s), {len(rules_rules)} route "
        f"rule(s), {len(rules_rule_set)} rule_set entry(ies) into singbox.json",
        level=Level.NOTE)
    return merged