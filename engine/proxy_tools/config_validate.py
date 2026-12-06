"""Fail-fast validation for `config/subscriptions.json`, `config/settings.json`
and `config/regions.json` -- the three hand-edited files.

This is deliberately the opposite of `file_io.py`'s best-effort readers.
Those exist for *generated/fetched* sources, where a miss should degrade
one half of a merge rather than abort the whole run. A file under
`config/` is different: it's hand-edited, load-bearing for every stage
that reads it, and a mistake in it (invalid JSON, a wrong type, a
required key left out) is an authoring error the person can fix in
seconds -- so it's better caught here, immediately and specifically,
than left to surface later as a confusing exception three stages deep,
or worse, silently swallowed by a best-effort loader falling back to
"nothing configured".

`validate_all_configs()` is the single entry point. Every stage's own
`main()` calls it first, right after argument parsing and before any
config file is used for real (see cli.py, rules/pipeline.py,
subscriptions/fetch.py, proxy/pipeline.py, assemble/pipeline.py,
subscriptions/health.py). It collects every problem across all three
files in one pass -- rather than stopping at the first -- logs them all
as FATAL, and exits the process immediately (status 2) before any stage
does real work. A run of several stages validates each unchanged file set
once: a set that passed is remembered for the life of the process, keyed by
each file's path, modification time and size, so an edit made while the run
goes is still checked by the next stage. A file that doesn't exist at all is not itself a
problem (each of the three is independently optional to a given run);
only a file that exists and is malformed is fatal.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

from .console import log, Level, Phase
from .paths import REGIONS_CONFIG, SETTINGS_CONFIG, SUBSCRIPTIONS_CONFIG

# ===========================================================================
# Shared helpers
# ===========================================================================


def _load_json_or_record(path: Path, problems: list[str]) -> Any | None:
    """None if `path` doesn't exist -- not itself a problem. Otherwise the
    parsed JSON value, or None with a problem appended on a read/parse
    failure."""
    if not path.exists():
        return None
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        problems.append(f"{path}: could not read file -- {exc}")
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        problems.append(f"{path}: invalid JSON -- {exc.msg} "
                        f"(line {exc.lineno}, column {exc.colno})")
        return None


def _check_regex(pattern: str, label: str, problems: list[str]) -> None:
    try:
        re.compile(pattern)
    except re.error as exc:
        problems.append(f"{label} is not a valid regular expression -- {exc}")


def _check_pattern_value(value: Any, label: str, problems: list[str]) -> None:
    """A regex string, a list of regex strings, or a {key: regex-or-list}
    object -- the shape both subscriptions.json's "invalid_proxy_node"
    (top-level and per-entry) and settings.json's "subscribe_proxy_node"
    take (see the Config reference). An unparseable regex is flagged here too, since a
    bad pattern would otherwise only surface later as a silent
    match-nothing."""
    if isinstance(value, str):
        if value:
            _check_regex(value, label, problems)
    elif isinstance(value, list):
        for i, item in enumerate(value):
            if not isinstance(item, str):
                problems.append(f"{label}[{i}] must be a string")
            elif item:
                _check_regex(item, f"{label}[{i}]", problems)
    elif isinstance(value, dict):
        for key, item in value.items():
            _check_pattern_value(item, f"{label}[{key!r}]", problems)
    else:
        problems.append(f"{label} must be a string, a list of strings, "
                        f"or an object of those")


# ===========================================================================
# config/subscriptions.json -- Config reference
# ===========================================================================


def _validate_subscriptions(path: Path, problems: list[str]) -> None:
    data = _load_json_or_record(path, problems)
    if data is None:
        return
    if not isinstance(data, dict):
        problems.append(f"{path}: top level must be a JSON object")
        return

    subscribe = data.get("subscribe")
    if subscribe is None:
        problems.append(f"{path}: missing required key 'subscribe'")
    elif not isinstance(subscribe, list):
        problems.append(f"{path}: 'subscribe' must be a JSON array")
    else:
        for i, entry in enumerate(subscribe):
            label = f"{path}: subscribe[{i}]"
            if not isinstance(entry, dict):
                problems.append(f"{label} must be a JSON object")
                continue
            name = entry.get("name")
            if not isinstance(name, str) or not name.strip():
                problems.append(f"{label}.name is required and must be a "
                                f"non-empty string")
            url = entry.get("url")
            if not isinstance(url, str) or not url.strip():
                problems.append(f"{label}.url is required and must be a "
                                f"non-empty string")
            if "enable" in entry and not isinstance(entry["enable"], bool):
                problems.append(f"{label}.enable must be a boolean")
            expir_date = entry.get("expir_date")
            if expir_date is not None and not isinstance(expir_date, str):
                problems.append(f"{label}.expir_date must be a string")
            if "invalid_proxy_node" in entry:
                _check_pattern_value(entry["invalid_proxy_node"],
                                    f"{label}.invalid_proxy_node", problems)

    if "invalid_proxy_node" in data:
        _check_pattern_value(data["invalid_proxy_node"],
                             f"{path}: 'invalid_proxy_node'", problems)


# ===========================================================================
# config/settings.json -- Config reference
# ===========================================================================


def _validate_settings(path: Path, problems: list[str]) -> None:
    data = _load_json_or_record(path, problems)
    if data is None:
        return
    if not isinstance(data, dict):
        problems.append(f"{path}: top level must be a JSON object")
        return

    if "subscribe_proxy_node" in data:
        _check_pattern_value(data["subscribe_proxy_node"],
                             f"{path}: 'subscribe_proxy_node'", problems)

    if "region_group" in data:
        region_group = data["region_group"]
        if not isinstance(region_group, (str, bool)):
            problems.append(f"{path}: 'region_group' must be a string or boolean")
        elif isinstance(region_group, str) and region_group:
            _check_regex(region_group, f"{path}: 'region_group'", problems)

    if "special_groups" in data:
        special_groups = data["special_groups"]
        if not isinstance(special_groups, dict):
            problems.append(f"{path}: 'special_groups' must be a JSON object")
        else:
            for name, spec in special_groups.items():
                if not isinstance(spec, dict):
                    problems.append(f"{path}: special_groups[{name!r}] must "
                                    f"be a JSON object")
                    continue
                if "emoji" in spec and not isinstance(spec["emoji"], str):
                    problems.append(f"{path}: special_groups[{name!r}].emoji "
                                    f"must be a string")

    if "network_interface_binding" in data:
        binding = data["network_interface_binding"]
        if not isinstance(binding, dict):
            problems.append(f"{path}: 'network_interface_binding' must be "
                            f"a JSON object")
        else:
            for key in ("direct", "proxy"):
                if key in binding and not isinstance(binding[key], str):
                    problems.append(f"{path}: network_interface_binding."
                                    f"{key} must be a string")

    if "singbox_rule_set_initial_path" in data:
        initial_path = data["singbox_rule_set_initial_path"]
        if initial_path is not None and not isinstance(initial_path, str):
            problems.append(f"{path}: 'singbox_rule_set_initial_path' must "
                            f"be a string")

    if "rules_cdn_ref" in data:
        rules_cdn_ref = data["rules_cdn_ref"]
        if rules_cdn_ref not in ("tag", "main"):
            problems.append(f"{path}: 'rules_cdn_ref' must be 'tag' or 'main', "
                            f"got {rules_cdn_ref!r}")


# ===========================================================================
# config/regions.json -- Config reference
# ===========================================================================


def _validate_regions(path: Path, problems: list[str]) -> None:
    data = _load_json_or_record(path, problems)
    if data is None:
        return
    if not isinstance(data, dict):
        problems.append(f"{path}: top level must be a JSON object")
        return

    for code, spec in data.items():
        label = f"{path}: {code!r}"
        if not isinstance(spec, dict):
            problems.append(f"{label} must be a JSON object")
            continue
        name = spec.get("name")
        if not isinstance(name, str) or not name.strip():
            problems.append(f"{label}.name is required and must be a "
                            f"non-empty string")
        regex = spec.get("regex")
        if not isinstance(regex, str) or not regex.strip():
            problems.append(f"{label}.regex is required and must be a "
                            f"non-empty string")
        else:
            _check_regex(regex, f"{label}.regex", problems)
        for optional_key in ("emoji", "icon"):
            value = spec.get(optional_key)
            if value is not None and not isinstance(value, str):
                problems.append(f"{label}.{optional_key} must be a string")


# ===========================================================================
# Entry point
# ===========================================================================


def collect_config_problems(*, subscriptions_path: Path | None = None,
                            settings_path: Path | None = None,
                            regions_path: Path | None = None) -> list[str]:
    """Every problem across the three config files, without logging or
    exiting -- validate_all_configs()'s own checks, factored out so a
    caller that wants to report problems itself (preflight/check.py) can
    reuse the exact same rules instead of restating them."""
    subscriptions_path = subscriptions_path or SUBSCRIPTIONS_CONFIG
    settings_path = settings_path or SETTINGS_CONFIG
    regions_path = regions_path or REGIONS_CONFIG

    problems: list[str] = []
    _validate_subscriptions(subscriptions_path, problems)
    _validate_settings(settings_path, problems)
    _validate_regions(regions_path, problems)
    return problems


# File sets (path, mtime_ns, size per file) that passed validation in this process; only a pass is remembered.
_PASSED: set[tuple] = set()


def _file_signature(paths: tuple[Path, ...]) -> tuple:
    signature = []
    for path in paths:
        try:
            stat = path.stat()
            signature.append((str(path), stat.st_mtime_ns, stat.st_size))
        except OSError:
            signature.append((str(path), None, None))   # absent: not a problem, but part of the identity
    return tuple(signature)


def validate_all_configs(*, subscriptions_path: Path | None = None,
                         settings_path: Path | None = None,
                         regions_path: Path | None = None) -> None:
    """Validate every config/*.json file that exists. On success, logs one
    NOTE-level summary and returns. On any problem -- malformed JSON or a
    schema violation in any of the three files -- logs every problem
    found as FATAL and calls sys.exit(2) immediately, before the calling
    stage does any real work.

    Each path defaults to paths.py's constant; a caller that resolved a
    non-default path itself (e.g. subscriptions/fetch.py's positional
    `config` argument) should pass it through here instead of relying on
    the default, so validation checks the file actually in use."""
    subscriptions_path = subscriptions_path or SUBSCRIPTIONS_CONFIG
    settings_path = settings_path or SETTINGS_CONFIG
    regions_path = regions_path or REGIONS_CONFIG

    signature = _file_signature((subscriptions_path, settings_path, regions_path))
    if signature in _PASSED:
        return

    problems = collect_config_problems(subscriptions_path=subscriptions_path,
                                       settings_path=settings_path, regions_path=regions_path)

    if not problems:
        _PASSED.add(signature)
        log(f"config validated: {subscriptions_path.name}, {settings_path.name}, "
            f"{regions_path.name} OK", level=Level.NOTE, phase=Phase.INIT)
        return

    log(f"{len(problems)} config problem(s) found in config/ -- aborting before "
        f"any stage runs", level=Level.FATAL, phase=Phase.INIT)
    for problem in problems:
        log(problem, level=Level.FATAL, phase=Phase.INIT)
    sys.exit(2)
