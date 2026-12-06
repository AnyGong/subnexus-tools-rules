#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Aggregate route-config output for the rules pipeline: the three files a
client profile actually consumes (generated/rules/singbox.json,
surge.conf and mihomo.yaml), each built from every block's written
rule-sets -- plus the content hash of rules.toml and the local sources
beside it (rules_digest()), which is stamped next to them so the app's
rules stage can tell whether a published snapshot was built from what is on
disk (rules/repo_sync.py waits for that, rules/local_pull.py checks it).

Related modules: cdn.py (the URL base and "rules_cdn_ref" the aggregates
point at) and initial_path.py (sing-box's `initial_path` setting).
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import NamedTuple

from ..console import log, Level, Phase
from ..file_io import atomic_write_text
from ..platforms import MIHOMO, PLATFORMS, SINGBOX, SURGE
from .formats import canonical_dump
from .rule_types import (DOMAIN, IP, PLATFORM_RULE_TYPES, PROCESS, RULE_TYPES,
                         RULES_LAYOUT_VERSION)
from .rules_file import (RULE_FILES_ONLY_FLAG, RULE_SET_NO_DOMAIN_FLAG,
                         RULE_SET_NO_IP_FLAG, RULE_SET_NO_PROCESS_FLAG,
                         slugify_filename, trailing_parameters)


# ---------------------------------------------------------------------------
# Aggregate route configs (generated/rules/singbox.json + surge.conf + mihomo.yaml)
# ---------------------------------------------------------------------------
#
# Beyond each block's own per-tag files, the whole set is wired into three
# aggregate route configs so a client profile can actually use them:
#
#   singbox.json  one `route.rule_set` entry per written rule-set (remote,
#                 binary .srs off cdn_base_url/singbox/<tag>.srs) plus a
#                 matching `route.rules` entry mapping it to an outbound.
#   surge.conf    one `RULE-SET,<url>,<outbound>` line per rule-set.
#   mihomo.yaml   a `rule-providers:` section (BehaviorDomain for a domain
#                 rule-set's mrs, BehaviorIP for an ip one's, BehaviorCL for
#                 a process one's classical .yaml) and a `rules:` section of
#                 `RULE-SET,<tag>,<policy>` lines; "direct" becomes
#                 REJECT-DROP. Only tags whose file exists under mihomo/ are
#                 listed.
#
# All stay flat at rules_dir's own root; the surge/, singbox/ and mihomo/
# subdirectories hold only the per-block files these aggregates reference.
#
# A block's outbound comes from rules.toml's second line when that is also
# a `#comment`. A block without one gets "" and a WARNING -- an obviously
# blank outbound that fails loudly downstream beats guessing a policy name
# and routing to the wrong one.
#
# A block that wrote several rule-sets (`<slug>_process`, `_domain`, `_ip`)
# gets one entry each, all sharing its one outbound; rules.toml has no way
# to specify one per rule type.

_AGGREGATE_FILENAMES = {"singbox": "singbox.json", "surge": "surge.conf", "mihomo": "mihomo.yaml"}

# The block-header flag that leaves each rule type's rule-set out of an aggregate.
_NO_TYPE_FLAG = {
    PROCESS: RULE_SET_NO_PROCESS_FLAG,
    DOMAIN: RULE_SET_NO_DOMAIN_FLAG,
    IP: RULE_SET_NO_IP_FLAG,
}

# The rule-provider anchor templates/mihomo.yaml defines for each rule type mihomo supports.
_MIHOMO_ANCHORS = {DOMAIN: "BehaviorDomain", IP: "BehaviorIP", PROCESS: "BehaviorCL"}

# The per-block file extension write_outputs() (build.py) writes each kind
# to under mihomo/: domain/ip are compiled .mrs, process is a classical
# .yaml rule-provider written directly (mrs has no process behavior).
_MIHOMO_EXTENSIONS = {DOMAIN: "mrs", IP: "mrs", PROCESS: "yaml"}

_MIHOMO_PROVIDER_KEY_SAFE = re.compile(r"[\w\u0080-\uffff.-]+")


class _Entry(NamedTuple):
    tag: str
    rule_type: str
    outbound: str
    surge_outbound: str
    trailing_parameters: tuple[str, ...]


def resolve_block_outbound(outbound: str,
                           outbound_names: dict[str, str] | None = None) -> tuple[str, str]:
    """(sing-box/mihomo outbound, Surge policy) a rules.toml block's raw
    `outbound` is written as. The `"direct"` sentinel becomes sing-box's
    `direct` and Surge's `DIRECT`; any other name is translated through
    `outbound_names` (groups_config.resolve_outbound_display_names()) to
    the emoji-prefixed name the proxy pipeline renders that group under,
    and passes through unchanged when it has no entry there. None skips
    the translation. This is the single place a block's outbound turns
    into the name an aggregate references -- write_route_configs() and the
    preflight check (preflight/) both go through it."""
    if outbound == "direct":
        return "direct", "DIRECT"
    resolved = outbound_names.get(outbound, outbound) if outbound_names else outbound
    return resolved, resolved


def mihomo_policy(outbound: str) -> str:
    """The policy a mihomo `RULE-SET` rule names for an entry's outbound:
    the `direct` sentinel is written as REJECT-DROP, anything else as is."""
    return "REJECT-DROP" if outbound == "direct" else outbound


def block_is_aggregated(block, platform: str) -> bool:
    """False when `block` is left out of `platform`'s aggregate route
    config entirely (`--rule-files-only`, bare or scoped to `platform`)."""
    return RULE_FILES_ONLY_FLAG not in block.flags[platform]


def aggregate_policy_refs(block_results: list, platform: str,
                          outbound_names: dict[str, str] | None = None
                          ) -> list[tuple[str, str, str]]:
    """[(rule-set tag, rule type, policy)] in emission order: the policy
    each of `platform`'s aggregate route entries names, exactly as
    write_route_configs() writes it. Blank policies are included -- that is
    a block missing its outbound line, which the aggregates carry through
    as an empty policy (sing-box `\"outbound\": \"\"`, a Surge `RULE-SET`
    line ending in a comma) or, for mihomo, drop."""
    out = []
    for entry in _platform_entries(block_results, platform, outbound_names):
        if platform == SURGE:
            policy = entry.surge_outbound
        elif platform == MIHOMO:
            policy = mihomo_policy(entry.outbound)
        else:
            policy = entry.outbound
        out.append((entry.tag, entry.rule_type, policy))
    return out


def _mihomo_aggregate(block_results: list, *, rules_dir: Path, cdn_base_url: str,
                      outbound_names: dict[str, str] | None = None) -> tuple[list, list]:
    providers, rules = [], []
    for entry in _platform_entries(block_results, MIHOMO, outbound_names):
        filename = f"{entry.tag}.{_MIHOMO_EXTENSIONS[entry.rule_type]}"
        if not (rules_dir / "mihomo" / filename).is_file():
            log(f"mihomo/{filename} was not written -- leaving {entry.tag} out of mihomo.yaml",
                level=Level.WARNING, phase=Phase.WRITE)
            continue
        if not entry.outbound:
            continue
        key = entry.tag if _MIHOMO_PROVIDER_KEY_SAFE.fullmatch(entry.tag) else json.dumps(entry.tag, ensure_ascii=False)
        policy = mihomo_policy(entry.outbound)
        anchor = _MIHOMO_ANCHORS[entry.rule_type]
        providers.append(f"  {key}: {{ <<: *{anchor}, url: {cdn_base_url}/mihomo/{filename} }}")
        rules.append(",".join((f"  - RULE-SET,{entry.tag},{policy}", *entry.trailing_parameters)))
    return providers, rules


def _platform_entries(block_results: list, platform: str,
                      outbound_names: dict[str, str] | None = None) -> list:
    """This one platform's ordered _Entry list -- every block's process
    rule-set first, then every domain one, then every ip one (RULE_TYPES),
    each group in rules.toml order -- with whichever of each block's flags
    are in effect for `platform` (RuleGroup.flags -- see the group flag
    format in rules_file.py) already applied: RULE_FILES_ONLY_FLAG drops
    the block entirely; RULE_SET_NO_PROCESS/DOMAIN/IP_FLAG drop that
    block's rule-set of that type; each RULE_TRAILING_PARAMETERS flag
    (no-resolve/dns-failed/reject/pre-matching, bare or scoped to this
    rule-set's own type via a `-process`/`-domain`/`-ip` suffix -- see
    trailing_parameters() in rules_file.py) is resolved per rule-set, not
    per block, since a suffixed flag can differ across a block's own
    process/domain/ip rule-sets. Rule types `platform` has no rule-set
    format for (rule_types.PLATFORM_RULE_TYPES) never appear. Absent any
    per-platform flags, this is identical for "singbox" and "surge".

    `outbound_names` (see groups_config.resolve_outbound_display_names())
    translates a block's raw 'outbound' -- a bare special_groups key --
    into the exact emoji-prefixed name the proxy pipeline actually renders
    that group under, via `.get(raw, raw)` (an unmapped name, e.g. the
    "direct" sentinel, passes through unchanged). None skips translation
    entirely, keeping every raw name as-is."""
    supported = PLATFORM_RULE_TYPES[platform]
    by_type: dict[str, list] = {rule_type: [] for rule_type in RULE_TYPES}
    for block, rule_sets in block_results:
        if not rule_sets:
            continue
        flags = block.flags[platform]
        if not block_is_aggregated(block, platform):
            continue
        resolved_outbound, surge_outbound = resolve_block_outbound(block.outbound, outbound_names)
        for rule_set in rule_sets:
            if rule_set.rule_type not in supported or _NO_TYPE_FLAG[rule_set.rule_type] in flags:
                continue
            entry_trailing_parameters = (
                trailing_parameters(flags, rule_set.rule_type)
                if platform in (SURGE, MIHOMO) else ()
            )
            by_type[rule_set.rule_type].append(
                _Entry(rule_set.tag, rule_set.rule_type, resolved_outbound, surge_outbound,
                       entry_trailing_parameters))
    return [entry for rule_type in RULE_TYPES for entry in by_type[rule_type]]


def write_route_configs(block_results: list, *, rules_dir: Path, cdn_base_url: str,
                        initial_path_prefix: str = "",
                        platforms: tuple = PLATFORMS,
                        outbound_names: dict[str, str] | None = None) -> None:
    """Write the aggregate route configs from `block_results`
    ([(RuleGroup, [RuleSet, ...]), ...] in rules.toml order). Blocks that
    wrote no rule-sets are left out of every file. Only the aggregates of
    `platforms` are written, and only they take part in the "missing
    outbound" and rule-files-only bookkeeping below.

    `initial_path_prefix` -- settings.json's "singbox_rule_set_initial_path"
    (see load_singbox_rule_set_initial_path()) -- is prepended, verbatim,
    straight onto each entry's own "{tag}.srs" to form its sing-box
    "initial_path": f"{initial_path_prefix}{tag}.srs". When it's "" (the
    default -- absent/blank/invalid in settings.json), "initial_path" is
    left out of every rule_set entry entirely rather than emitted empty.

    Emission order: every block's process rule-set first, then every
    domain one, then every ip one (rule_types.RULE_TYPES), each group in
    rules.toml order -- rather than interleaving each block's set. The
    cheapest test goes first: a process name is already known locally,
    domain matching runs off already-sniffed SNI/Host, and an ip_cidr match
    against a fake-ip destination generally forces an on-demand real-DNS
    resolution. Front-loading the cheap checks means a connection pays that
    cost once, after every process and domain rule has failed, instead of
    repeatedly on the way to a later match. Applied identically to every
    format *unless* a block's header line scoped a flag to just one of them
    (`--singbox=...`/`--surge=...`/`--mihomo=...` -- see rules_file.py) --
    absent that, they never disagree.

    A block's RULE_FILES_ONLY_FLAG and RULE_SET_NO_PROCESS/DOMAIN/IP_FLAG
    (rules.toml's per-block header flags -- see rules_file.py) are resolved per
    platform by _platform_entries(): a block still wrote its own
    surge/singbox/mihomo/source files above regardless, but rule-files-only
    drops it from whichever aggregate(s) it names, and the rule-set-no-*
    flags drop its rule-set of that type from whichever aggregate(s) they
    name. A block excluded from an aggregate this way also skips the
    "missing outbound" warning below for that aggregate, since an entry
    that isn't going into route.rules never needs one.

    `outbound_names` -- see groups_config.resolve_outbound_display_names()
    -- is forwarded to _platform_entries() for every platform, so every
    aggregate's outbound/policy references agree with the proxy
    pipeline's emoji-prefixed special_groups names. None (the default)
    leaves every raw rules.toml outbound name as-is."""
    aggregate_platforms = [p for p in _AGGREGATE_FILENAMES if p in platforms]
    _log_aggregate_bookkeeping(block_results, aggregate_platforms)

    rules_dir.mkdir(parents=True, exist_ok=True)
    if SINGBOX in platforms:
        _write_singbox_aggregate(block_results, rules_dir, cdn_base_url,
                                 initial_path_prefix, outbound_names)
    if SURGE in platforms:
        _write_surge_aggregate(block_results, rules_dir, cdn_base_url, outbound_names)
    if MIHOMO in platforms:
        _write_mihomo_aggregate(block_results, rules_dir, cdn_base_url, outbound_names)


def _log_aggregate_bookkeeping(block_results: list, aggregate_platforms: list[str]) -> None:
    """The two per-block notices write_route_configs() emits before writing:
    a WARNING for a block that reaches an aggregate with no outbound, and
    a NOTE for a rule-files-only block left out of some aggregate."""
    for block, block_rule_sets in block_results:
        if not block_rule_sets or block.outbound:
            continue
        if any(RULE_FILES_ONLY_FLAG not in block.flags[p] for p in aggregate_platforms):
            log(f"{slugify_filename(block.name)}: no outbound set (rules.toml block is missing its "
                f"second-line #comment) -- writing an empty outbound into the generated configs",
                level=Level.WARNING, phase=Phase.WRITE)

    for block, block_rule_sets in block_results:
        if not block_rule_sets:
            continue
        excluded = [p for p in aggregate_platforms if RULE_FILES_ONLY_FLAG in block.flags[p]]
        if excluded:
            names = [_AGGREGATE_FILENAMES[p] for p in excluded]
            where = names[0] if len(names) == 1 else f"{', '.join(names[:-1])} and {names[-1]}"
            log(f"{slugify_filename(block.name)}: rule-files-only -- writing its own files but "
                f"leaving it out of the aggregate route of {where}", level=Level.NOTE, phase=Phase.WRITE)


def _write_singbox_aggregate(block_results: list, rules_dir: Path, cdn_base_url: str,
                             initial_path_prefix: str,
                             outbound_names: dict[str, str] | None) -> None:
    rules, rule_sets = [], []
    for entry in _platform_entries(block_results, SINGBOX, outbound_names):
        tag = entry.tag
        rule_set_entry = {
            "type": "remote",
            "tag": tag,
            "format": "binary",
            "url": f"{cdn_base_url}/singbox/{tag}.srs",
        }
        if initial_path_prefix:
            rule_set_entry["initial_path"] = f"{initial_path_prefix}{tag}.srs"
        rule_sets.append(rule_set_entry)
        rules.append({"rule_set": [tag], "outbound": entry.outbound})

    singbox_doc = {"route": {"rules": rules, "rule_set": rule_sets}}
    singbox_path = rules_dir / "singbox.json"
    atomic_write_text(singbox_path, canonical_dump(singbox_doc))
    log(f"wrote {singbox_path} ({len(rules)} rule(s))", level=Level.SUCCESS, phase=Phase.WRITE)


def _write_surge_aggregate(block_results: list, rules_dir: Path, cdn_base_url: str,
                           outbound_names: dict[str, str] | None) -> None:
    surge_lines = [",".join((f"RULE-SET,{cdn_base_url}/surge/{entry.tag}.conf,{entry.surge_outbound}",
                             *entry.trailing_parameters))
                   for entry in _platform_entries(block_results, SURGE, outbound_names)]
    surge_path = rules_dir / "surge.conf"
    atomic_write_text(surge_path, "\n".join(surge_lines) + ("\n" if surge_lines else ""))
    log(f"wrote {surge_path} ({len(surge_lines)} line(s))", level=Level.SUCCESS, phase=Phase.WRITE)


def _write_mihomo_aggregate(block_results: list, rules_dir: Path, cdn_base_url: str,
                            outbound_names: dict[str, str] | None) -> None:
    mihomo_providers, mihomo_rules = _mihomo_aggregate(
        block_results, rules_dir=rules_dir, cdn_base_url=cdn_base_url,
        outbound_names=outbound_names)
    mihomo_path = rules_dir / "mihomo.yaml"
    atomic_write_text(
        mihomo_path, "\n".join(["rule-providers:", *mihomo_providers, "rules:", *mihomo_rules]) + "\n")
    log(f"wrote {mihomo_path} ({len(mihomo_rules)} rule(s))", level=Level.SUCCESS, phase=Phase.WRITE)


def custom_sources_digest(custom_dir: Path | None) -> bytes:
    """The part of rules_digest() that stands for the hand-written local
    sources in `custom_dir` (rules/custom/): each visible file's name and
    the sha256 of its bytes, in name order. b"" when there is no such
    directory or no file in it, so a project without local sources digests
    exactly as it did before they were counted.

    These files feed every block that points at one by path, so editing
    one changes the compiled rule-sets just as editing rules.toml does --
    yet rules.toml's bytes stay identical. Hidden files (Finder's
    .DS_Store, say) are left out: the publisher never has them, and they
    change nothing a block reads. A file that cannot be read is skipped
    with a WARNING; the digest then differs from the snapshot's, which
    refuses the pull rather than missing the edit."""
    if custom_dir is None or not custom_dir.is_dir():
        return b""
    parts = []
    for path in sorted(p for p in custom_dir.iterdir() if p.is_file() and not p.name.startswith(".")):
        try:
            data = path.read_bytes()
        except OSError as e:
            log(f"could not read {path} for the rules digest: {e}", level=Level.WARNING, phase=Phase.WRITE)
            continue
        parts.append(path.name.encode("utf-8") + b"\0" + hashlib.sha256(data).digest())
    return b"\ncustom-sources\n" + b"".join(parts) if parts else b""


def rules_digest(rules_bytes: bytes,
                 outbound_names: dict[str, str] | None = None,
                 custom_dir: Path | None = None) -> str:
    """The hex sha256 a published snapshot is stamped with: rules.toml's
    exact bytes, unreduced, prefixed with the rule-set layout revision
    (rule_types.RULES_LAYOUT_VERSION).

    Hashes everything in the file, group flags and outbound settings included:
    both feed write_route_configs() and change the generated aggregates
    (RULE_TRAILING_PARAMETERS flags, `rule-files-only`, `rule-set-no-*`, a
    group's outbound), though never the fetched or compiled per-group files.
    A flags-or-outbound-only edit must change the digest, or the local-pull
    staleness check would accept a published snapshot that does not reflect
    it. Hashing the raw bytes trades a false abort on a no-op edit (an inline
    annotation comment) for never missing one that matters -- see
    rules_file_sha256() and local_pull.py's module docstring for the check this
    feeds.

    Folding the layout revision in means a tag published under a different
    file layout -- other names, other formats -- never matches the
    rules.toml on disk even though the bytes of rules.toml are the same,
    so a local pull refuses it instead of mixing layouts.

    `outbound_names` (groups_config.resolve_outbound_display_names(), i.e.
    settings.json's special_groups -> the exact emoji-prefixed names) is
    folded in too. write_route_configs() bakes those names into every
    aggregate's outbound/policy references, so a special_groups edit
    (adding/removing an "emoji", renaming a group) changes the aggregates
    just as much as a rules.toml edit does -- yet rules.toml's own bytes
    stay identical, so a tag built before that edit must not pass for the
    current one. None digests rules.toml only.

    `custom_dir` (rules/custom/, see custom_sources_digest()) is folded in
    as well: a local source a block names by path is compiled into that
    block's rule-sets, so editing it changes what a published snapshot
    holds while rules.toml stays byte for byte the same. Without it, a
    local pull would take the published rule-sets and the rebuilt config
    would point at them without the edit. None leaves the local sources
    out."""
    names_part = b""
    if outbound_names:
        names_part = b"\noutbound-names\n" + json.dumps(
            outbound_names, ensure_ascii=False, sort_keys=True).encode("utf-8")
    return hashlib.sha256(f"layout-{RULES_LAYOUT_VERSION}\n".encode("ascii")
                          + rules_bytes + names_part + custom_sources_digest(custom_dir)).hexdigest()


def rules_file_sha256(rules_file: Path,
                      outbound_names: dict[str, str] | None = None,
                      custom_dir: Path | None = None) -> str:
    """rules_digest() of rules.toml's current on-disk *content* and, when
    `custom_dir` is given, of the local sources beside it.

    Content, not mtime: touching the file (or editing it and reverting
    the edit) changes the mtime without changing a single byte, which
    made the old mtime-based staleness check fire on files that hadn't
    actually changed. Hashing the bytes themselves means only a real
    edit changes the result."""
    return rules_digest(rules_file.read_bytes(), outbound_names, custom_dir)


def write_rules_hash(rules_bytes: bytes, rules_dir: Path,
                     outbound_names: dict[str, str] | None = None,
                     custom_dir: Path | None = None) -> str:
    """Write rules_digest(rules_bytes) to `rules_dir/rules.sha256`, flat
    at the root alongside the aggregates so it's published verbatim
    right along with them. This is what a local run later compares its
    own rules.toml and local sources against, to tell whether a pulled
    tag was actually built from what is on disk right now, in the current
    layout."""
    digest = rules_digest(rules_bytes, outbound_names, custom_dir)
    atomic_write_text(rules_dir / "rules.sha256", digest + "\n")
    return digest
