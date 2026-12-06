"""Per-block build logic for the rules pipeline: merging fetched sing-box
docs into one rule-set, splitting it by rule type (process / domain / ip --
see rule_types.py), applying the blacklist, and writing each rule-set's
per-client files (surge/<tag>.conf, singbox/<tag>.srs, mihomo/<tag>.mrs,
source/<tag>.json) where `<tag>` is `<slug>_<kind>`.

Run by the rules repository's task (task.py), which calls process_block()
here once per rules/rules.toml block.

Every writer takes the run's `platforms` (see ../platforms.py) and produces
only those clients' per-tag files; the canonical source/<tag>.json is
platform-neutral and always written.
"""
from __future__ import annotations

import concurrent.futures
import fnmatch
import re
import threading
from pathlib import Path

from ..console import log, phase, Level, Phase
from ..file_io import atomic_write_text
from ..platforms import MIHOMO, PLATFORMS, SINGBOX, SURGE
from .formats import (canonical_dump, compile_to_mrs, compile_to_srs,
                      convert_ruleset_to_conf, convert_ruleset_to_yaml)
from .rule_types import (PLATFORM_RULE_TYPES, PROCESS, RULE_TYPES, RuleSet,
                         TYPE_FIELDS, rule_set_tag)
from .fetch_cache import (DEFAULT_FETCH_CONCURRENCY, MERGE_FIELDS, FetchError, fetch_source,
                          parse_source, write_remote_copy)
from .rules_file import RuleGroup, slugify_filename, split_url_annotation, to_raw_url

# Glob-style patterns ('*' matches any run of characters). Any merged rule
# value matching one is dropped before output is written. Extend with
# repeated `--blacklist PATTERN`; disable with `--no-default-blacklist`.
BLACKLIST = [
    "*.skk.moe",
]


# Every mergeable field must belong to exactly one rule type, or split_by_type()
# would silently drop it.
_typed_fields = [f for fields in TYPE_FIELDS.values() for f in fields]
if sorted(_typed_fields) != sorted(MERGE_FIELDS):
    raise RuntimeError(f"rule_types.TYPE_FIELDS {sorted(_typed_fields)} must cover "
                       f"fetch_cache.MERGE_FIELDS {sorted(MERGE_FIELDS)} exactly")


# ---------------------------------------------------------------------------
# Merge + split (by rule type: process / domain / ip)
# ---------------------------------------------------------------------------

def merge_docs(docs: list) -> dict:
    """Merge every rule field across a list of sing-box docs into one
    {field: [values...]} dict, de-duplicated while preserving first-seen
    order."""
    merged = {field: [] for field in MERGE_FIELDS}
    seen = {field: set() for field in MERGE_FIELDS}
    for doc in docs:
        for rule in doc.get("rules", []) or []:
            if not isinstance(rule, dict):
                continue
            for field in MERGE_FIELDS:
                for value in rule.get(field) or []:
                    if value not in seen[field]:
                        seen[field].add(value)
                        merged[field].append(value)
    return merged


def split_by_type(merged: dict) -> dict:
    """Split a merged field dict into one sing-box document per rule type
    (rule_types.RULE_TYPES) that has any rules, keyed by type and in
    RULE_TYPES order: {"process": doc, "domain": doc, "ip": doc}, minus the
    kinds the block has nothing for.

    Each document is `{"version": 1, "rules": [{field: [...], ...}]}` with
    that type's fields (rule_types.TYPE_FIELDS) in a single rule object. A
    process rule therefore never shares a rule object with a domain one --
    which sing-box would AND together rather than OR -- because they are
    never in the same rule-set at all."""
    docs = {}
    for rule_type in RULE_TYPES:
        fields = {field: merged[field] for field in TYPE_FIELDS[rule_type] if merged.get(field)}
        if fields:
            docs[rule_type] = {"version": 1, "rules": [fields]}
    return docs


# ---------------------------------------------------------------------------
# Blacklist (see BLACKLIST at the top)
# ---------------------------------------------------------------------------

def compile_blacklist(patterns: list) -> list:
    """Compile glob-style patterns into case-insensitive whole-value
    regexes."""
    return [re.compile(fnmatch.translate(p), re.IGNORECASE) for p in patterns]


def is_blacklisted(value: str, compiled_patterns: list) -> bool:
    return any(p.match(value) for p in compiled_patterns)


def apply_blacklist(merged: dict, blacklist_patterns: list):
    """Drop any merged rule value matching one of blacklist_patterns.
    Returns (filtered_merged, removed), the latter listing what was
    dropped so the caller can log it."""
    if not blacklist_patterns:
        return merged, {field: [] for field in MERGE_FIELDS}

    compiled = compile_blacklist(blacklist_patterns)
    filtered = {}
    removed = {}
    for field, values in merged.items():
        kept, dropped = [], []
        for value in values:
            (dropped if is_blacklisted(str(value), compiled) else kept).append(value)
        filtered[field] = kept
        removed[field] = dropped
    return filtered, removed


# ---------------------------------------------------------------------------
# Per-block output
# ---------------------------------------------------------------------------

def _rule_count(doc: dict) -> int:
    """Total rule values across EVERY object in doc["rules"], not just the
    first -- split_main_and_ip() can emit two, so counting only rules[0]
    would undercount any block with process_name entries."""
    rules = doc.get("rules") or [{}]
    return sum(len(v) for rule in rules if isinstance(rule, dict) for v in rule.values())


def write_outputs(slug: str, rule_type: str, doc: dict, *, rules_dir: Path,
                  sing_box_bin: str, mihomo_bin: str = "mihomo",
                  platforms: tuple = PLATFORMS) -> str:
    """Write one rule-set -- `slug`'s rules of kind `rule_type`, as `doc` --
    under rules_dir, split by client format. With `tag` = `<slug>_<rule_type>`
    (rule_types.rule_set_tag()), for each platform in `platforms` that has a
    format for this kind (rule_types.PLATFORM_RULE_TYPES):

        surge     `surge/<tag>.conf`
        singbox   `singbox/<tag>.srs`   (compiled by sing-box)
        mihomo    `mihomo/<tag>.mrs`    (compiled by mihomo; domain and ip)
        mihomo    `mihomo/<tag>.yaml`   (classical rule-provider payload; process only --
                                        .mrs has no process behavior, so this is written
                                        directly, no compile step)

    plus `source/<tag>.json` whatever the platforms. That JSON is the
    canonical form every client file derives from. It's kept rather than
    deleted, both so the publish step ships it alongside the others with no
    extra wiring and because it doubles as the input compile_to_srs()
    needs. rules_dir's own root stays clear for the aggregates, so this
    per-tag JSON lives in source/.

    A binary is only invoked for the platform that needs it, so a run that
    leaves singbox or mihomo out of `platforms` never touches that binary.
    Returns the tag."""
    tag = rule_set_tag(slug, rule_type)
    source_dir = rules_dir / "source"
    rules_dir.mkdir(parents=True, exist_ok=True)
    source_dir.mkdir(parents=True, exist_ok=True)

    json_path = source_dir / f"{tag}.json"
    count = _rule_count(doc)

    if SURGE in platforms:
        surge_dir = rules_dir / "surge"
        surge_dir.mkdir(parents=True, exist_ok=True)
        conf_path = surge_dir / f"{tag}.conf"
        atomic_write_text(conf_path, convert_ruleset_to_conf(doc))
        log(f"wrote surge/{conf_path.name} ({count} rule value(s))", level=Level.SUCCESS, phase=Phase.WRITE, indent=1)

    atomic_write_text(json_path, canonical_dump(doc))
    log(f"wrote source/{json_path.name}", level=Level.SUCCESS, phase=Phase.WRITE, indent=1)

    if SINGBOX in platforms:
        singbox_dir = rules_dir / "singbox"
        singbox_dir.mkdir(parents=True, exist_ok=True)
        srs_path = singbox_dir / f"{tag}.srs"
        ok, msg = compile_to_srs(sing_box_bin, json_path, srs_path)
        if ok:
            log(f"wrote singbox/{srs_path.name}", level=Level.SUCCESS, phase=Phase.WRITE, indent=1)
        else:
            log(f"could not compile singbox/{srs_path.name}: {msg}", level=Level.WARNING, phase=Phase.WRITE, indent=1)

    if MIHOMO in platforms:
        if rule_type not in PLATFORM_RULE_TYPES[MIHOMO]:
            log(f"mihomo has no rule-set format for {rule_type} rules -- {tag} not written to mihomo/",
                level=Level.NOTE, phase=Phase.WRITE, indent=1)
        elif rule_type == PROCESS:
            # .mrs has no process behavior (see doc_to_mihomo_variants()), so
            # process rule-sets go out as a classical rule-provider .yaml
            # instead -- written directly from doc, no compile step needed.
            mihomo_dir = rules_dir / "mihomo"
            mihomo_dir.mkdir(parents=True, exist_ok=True)
            yaml_path = mihomo_dir / f"{tag}.yaml"
            atomic_write_text(yaml_path, convert_ruleset_to_yaml(doc))
            log(f"wrote mihomo/{yaml_path.name}", level=Level.SUCCESS, phase=Phase.WRITE, indent=1)
        else:
            mihomo_dir = rules_dir / "mihomo"
            mihomo_dir.mkdir(parents=True, exist_ok=True)
            mrs_path = mihomo_dir / f"{tag}.mrs"
            results = compile_to_mrs(mihomo_bin, json_path, mrs_path, doc=doc)
            failures = [r["msg"] for r in results if not r["ok"]]
            if failures:
                log(f"could not compile mihomo/{mrs_path.name}: {'; '.join(failures)}",
                    level=Level.WARNING, phase=Phase.WRITE, indent=1)
            else:
                log(f"wrote mihomo/{mrs_path.name}", level=Level.SUCCESS, phase=Phase.WRITE, indent=1)
    return tag


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------

def process_block(block: RuleGroup, *, project_root: Path, rules_dir: Path, cache_dir: Path,
                  tmp_dir: Path, sing_box_bin: str, mihomo_bin: str = "mihomo",
                  ttl_seconds: int, timeout: int,
                  blacklist_patterns: list = (), fetch_concurrency: int = DEFAULT_FETCH_CONCURRENCY,
                  remote_dir: Path = None, platforms: tuple = PLATFORMS) -> list:
    """Fetch, merge and write one rules.toml block.

    Returns the rule-sets it actually wrote, as RuleSet(rule_type, tag) in
    rule_types.RULE_TYPES order -- e.g. for `claude-ai`,
    `[RuleSet("process", "claude-ai_process"), RuleSet("domain", "claude-ai_domain")]`,
    with only the kinds the block had rules of -- or `[]` when every source
    failed or the merged rules were empty. main() collects these to drive
    write_route_configs().

    `remote_dir`, when given, also mirrors every fetched source's raw
    bytes there. None skips the mirror entirely. `platforms` limits which
    clients' per-tag files are written (see write_outputs()); the returned
    rule-sets are the same whichever platforms are built."""
    slug = slugify_filename(block.name)
    total = len(block.urls)
    docs_by_index = [None] * total
    log_lock = threading.Lock()
    progress = {"done": 0}

    def _fetch_one(source: str, raw_url: str, label: str):
        # A FetchError is fatal and propagates to main(), which aborts.
        content = fetch_source(source, cache_dir=cache_dir, project_root=project_root,
                               ttl_seconds=ttl_seconds, timeout=timeout,
                               progress_label=f"{slug}: {label}")
        if remote_dir is not None:
            # Mirror under the ORIGINAL URL, not the raw-converted one.
            write_remote_copy(raw_url, content, remote_dir=remote_dir)
        try:
            doc, stats = parse_source(source, content, sing_box_bin=sing_box_bin, tmp_dir=tmp_dir)
        except Exception as e:  # noqa: BLE001 - bad/unsupported source, skip and keep going
            with log_lock:
                progress["done"] += 1
                log(f"[{progress['done']}/{total}] skipping {label}: could not parse as a rule-set ({e})",
                    level=Level.WARNING, phase=Phase.FETCH, indent=1)
            return None

        with log_lock:
            progress["done"] += 1
            if stats and stats["skipped_count"]:
                log(f"[{progress['done']}/{total}] {label}: {stats['skipped_count']} item(s) skipped "
                    f"(unsupported directive/field)", level=Level.WARNING, phase=Phase.FETCH, indent=1)
            log(f"[{progress['done']}/{total}] fetched {label}", level=Level.INFO, phase=Phase.FETCH, indent=1)
        return doc

    with phase(Phase.FETCH, label=f"FETCH {slug} ({total} source(s))"):
        # Concurrent but capped: each in-flight fetch streams to disk, so
        # an unbounded pool would race many large downloads at once.
        workers = max(1, min(fetch_concurrency, total)) if total else 1
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            future_to_index = {}
            for index, entry in enumerate(block.urls):
                raw_url, annotation = split_url_annotation(entry)
                source = to_raw_url(raw_url) if raw_url.startswith("http") else raw_url
                label = source + (f"  # {annotation}" if annotation else "")
                future_to_index[pool.submit(_fetch_one, source, raw_url, label)] = index

            for future in concurrent.futures.as_completed(future_to_index):
                try:
                    doc = future.result()
                except FetchError:
                    # Fatal -- stop queueing new work and propagate, rather
                    # than spend bandwidth on sources about to be discarded.
                    pool.shutdown(wait=False, cancel_futures=True)
                    raise
                if doc is not None:
                    docs_by_index[future_to_index[future]] = doc

    # rules.toml order, not completion order, so de-duplication and
    # output stay deterministic run to run.
    docs = [d for d in docs_by_index if d is not None]

    if not docs:
        log(f"{slug}: no usable sources, nothing written", level=Level.WARNING, phase=Phase.WRITE)
        return []

    with phase(Phase.MERGE, label=f"MERGE {slug}"):
        merged, removed = apply_blacklist(merge_docs(docs), blacklist_patterns)
        removed_total = sum(len(v) for v in removed.values())
        if removed_total:
            samples = [v for values in removed.values() for v in values]
            shown = ", ".join(samples[:5]) + (", ..." if len(samples) > 5 else "")
            log(f"{slug}: removed {removed_total} blacklisted entr{'y' if removed_total == 1 else 'ies'} "
                f"({shown})", level=Level.NOTE, indent=1)
        else:
            log(f"{slug}: merged {len(docs)} source(s), nothing blacklisted", level=Level.INFO, indent=1)

        docs_by_type = split_by_type(merged)

    written_tags = []
    with phase(Phase.WRITE, label=f"WRITE {slug}"):
        for rule_type, doc in docs_by_type.items():
            tag = write_outputs(slug, rule_type, doc, rules_dir=rules_dir,
                                sing_box_bin=sing_box_bin, mihomo_bin=mihomo_bin, platforms=platforms)
            written_tags.append(RuleSet(rule_type, tag))
        if not written_tags:
            log(f"{slug}: merged rule-set is empty, nothing written", level=Level.WARNING, phase=Phase.WRITE)

    return written_tags