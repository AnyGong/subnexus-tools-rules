"""sing-box's per-rule-set `initial_path` (settings.json
"singbox_rule_set_initial_path"): reading the setting, keeping
singbox.json's entries in step with it, and seeding the on-disk copies.

`initial_path` is controlled solely by that one setting. When it is absent, empty or invalid, no `initial_path` is ever
written and the seed step is skipped entirely.
"""
from __future__ import annotations

import json
import shutil
from pathlib import Path

from ..console import log, Level, Phase
from ..file_io import atomic_write_text
from ..settings import load_settings_object


def load_singbox_rule_set_initial_path(path: Path) -> str:
    """Load settings.json's optional "singbox_rule_set_initial_path" -- the
    prefix each rule_set's sing-box "initial_path" is built from, as
    f"{prefix}{tag}.srs" (see write_route_configs()). The value is used
    verbatim, exactly as written in settings.json -- nothing is inserted
    between the prefix and "{tag}.srs", so include a trailing "/" (or
    whatever separator the target filesystem needs) in the prefix itself.

    Best-effort: a missing file, a missing/blank/non-string property, or
    an unparseable/malformed settings.json all return "" -- write_route_
    configs() then omits "initial_path" from every rule_set entry
    entirely, per this property's own contract ("If ... empty or does not
    exist, the initial_path property will not be set during final
    generation")."""
    data = load_settings_object(
        path, ignoring="ignoring 'singbox_rule_set_initial_path' (no 'initial_path' will be set)")
    if data is None:
        return ""

    value = data.get("singbox_rule_set_initial_path")
    if value is None or value == "":
        return ""
    if not isinstance(value, str):
        log(f"{path}: 'singbox_rule_set_initial_path' is not a string; ignoring "
            f"(no 'initial_path' will be set)", level=Level.WARNING)
        return ""
    return value


def sync_singbox_rule_set_initial_path(singbox_json_path: Path, initial_path_prefix: str) -> None:
    """Ensure rule_set entries in singbox.json strictly reflect initial_path_prefix.
    If initial_path_prefix is non-empty, entry['initial_path'] = f"{initial_path_prefix}{tag}.srs".
    If initial_path_prefix is empty, 'initial_path' is removed from all entries.
    """
    if not singbox_json_path.is_file():
        return
    try:
        doc = json.loads(singbox_json_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        log(f"could not read {singbox_json_path} to sync initial_path: {e}", level=Level.WARNING)
        return

    route = doc.get("route")
    if not isinstance(route, dict):
        return
    rule_sets = route.get("rule_set")
    if not isinstance(rule_sets, list):
        return

    changed = False
    for entry in rule_sets:
        if not isinstance(entry, dict):
            continue
        tag = entry.get("tag")
        if not tag:
            continue
        if initial_path_prefix:
            expected = f"{initial_path_prefix}{tag}.srs"
            if entry.get("initial_path") != expected:
                entry["initial_path"] = expected
                changed = True
        else:
            if "initial_path" in entry:
                del entry["initial_path"]
                changed = True

    if changed:
        try:
            atomic_write_text(singbox_json_path, json.dumps(doc, indent=2, ensure_ascii=False) + "\n")
        except OSError as e:
            log(f"could not write {singbox_json_path} when syncing initial_path: {e}", level=Level.WARNING)


def _is_current_copy(src: Path, dest: Path) -> bool:
    """Whether `dest` is already the copy copy2() would leave of `src`: same size and modification time (copy2 keeps
    the time), so a rules directory that did not change is not copied over again at every run."""
    try:
        a, b = src.stat(), dest.stat()
    except OSError:
        return False
    return a.st_size == b.st_size and a.st_mtime_ns == b.st_mtime_ns


def seed_initial_paths(rules_dir: Path, singbox_json_path: Path) -> None:
    """Seed sing-box's on-disk fallback location for every rule_set entry
    in `singbox_json_path`, so a local instance has each one's
    `initial_path` already populated and needn't fetch the remote url
    before it can start routing.

    Reads each entry's own `initial_path` straight out of the JSON rather
    than recomputing a destination from a ref/tag, so this works
    identically whichever `singbox_json_path` it's pointed at: the one the
    repository's task wrote under `rules_dir`, or the one the rules stage
    just pulled into a snapshot dir -- the repository builds without a
    prefix, so the pulled one is brought in step with settings.json here.

    Matches each entry's `tag` to `<rules_dir>/singbox/<tag>.srs` -- the
    same singbox/ subdirectory sits alongside singbox.json in both a
    built rules_dir and a pulled snapshot dir.

    Only meaningful on the machine that runs sing-box: inside GitHub Actions
    that path is rarely writable and there's no local instance to seed anyway.

    Best-effort: this destination usually needs root, so a PermissionError
    or any other per-file OSError is a WARNING, not an abort. The build
    output under rules_dir is unaffected either way."""
    try:
        doc = json.loads(singbox_json_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        log(f"could not read {singbox_json_path} to seed initial_path copies: {e}",
            level=Level.WARNING, phase=Phase.WRITE)
        return

    rule_sets = (doc.get("route") or {}).get("rule_set") or []
    singbox_dir = rules_dir / "singbox"

    copied, total = 0, 0
    for entry in rule_sets:
        if not isinstance(entry, dict):
            continue
        initial_path, tag = entry.get("initial_path"), entry.get("tag")
        if not initial_path or not tag:
            continue
        total += 1
        src_path = singbox_dir / f"{tag}.srs"
        if not src_path.is_file():
            log(f"{src_path} missing -- can't seed {initial_path}", level=Level.WARNING, phase=Phase.WRITE)
            continue
        dest_path = Path(initial_path)
        if _is_current_copy(src_path, dest_path):
            copied += 1
            continue
        try:
            dest_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_path, dest_path)
        except OSError as e:
            log(f"could not copy {src_path.name} to {dest_path}: {e}", level=Level.WARNING, phase=Phase.WRITE)
            continue
        copied += 1

    if total == 0:
        log(f"no rule_set entries with an initial_path in {singbox_json_path} -- nothing to seed",
            level=Level.INFO, phase=Phase.WRITE)
        return
    log(f"seeded {copied}/{total} initial_path copy(ies) from {singbox_dir}",
        level=Level.SUCCESS if copied == total else Level.WARNING, phase=Phase.WRITE)