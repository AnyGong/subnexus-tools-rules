"""Best-effort access to config/settings.json.

Every optional setting is read by the module that owns it (naming.py reads
"invalid_proxy_node", region_groups.py "region_group", ...), but they all
share the same tolerance rules, implemented once here: a missing file is
silent; an unparseable file or a non-object top level is a WARNING that
names what is being ignored. Either way the caller gets None and falls
back to that setting's default. Strict validation is config_validate.py's
job, run first by every stage.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .console import log, Level, Phase


def load_settings_object(path: Path, *, ignoring: str,
                         phase: Phase | None = None) -> dict[str, Any] | None:
    """settings.json's top-level object, or None when the file is missing,
    unparseable, or not a JSON object. `ignoring` completes the warning
    ("...; <ignoring>") and states the consequence, e.g. "ignoring
    'special_groups'"."""
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001 -- any read/parse failure degrades the same way
        log(f"could not parse {path} as JSON: {exc}; {ignoring}",
            level=Level.WARNING, phase=phase)
        return None
    if not isinstance(data, dict):
        log(f"{path} does not contain a JSON object at its top level; {ignoring}",
            level=Level.WARNING, phase=phase)
        return None
    return data
