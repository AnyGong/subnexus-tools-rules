"""Clash subscription YAML -> list of proxy dicts.

Client-agnostic: the sing-box and Surge converters both consume the list
this returns, so the parsing lives here once rather than in either of them.
"""
from __future__ import annotations

import base64
from typing import Any

import yaml

from ..console import log, Level


def parse_clash_yaml(text: str) -> list[dict[str, Any]]:
    """Parse a Clash subscription YAML text and extract the proxies list.

    Handles several common malformed cases:
    - UTF-8 BOM at the start of the file
    - Missing 'proxies:' key (treats the whole YAML as a bare proxy list)
    - YAML that is just a bare list of proxies
    - YAML that has proxies under a different key name
    - Base64 encoded content (common for some subscription providers)

    Returns the list of valid proxy dicts (entries that are not dicts or
    have no "name" are dropped). Raises ValueError when the text is neither
    valid YAML nor base64-encoded YAML, or holds no proxy list at all.
    """
    text = text.lstrip("\ufeff")

    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        log(f"YAML parsing failed ({exc}); trying base64 decode "
            f"(some providers encode the whole subscription)", level=Level.DEBUG)
        try:
            decoded = base64.b64decode(text).decode('utf-8', errors='ignore')
            data = yaml.safe_load(decoded)
            log(f"base64-decoded successfully, type: {type(data).__name__}",
                level=Level.NOTE)
        except Exception:
            raise ValueError(f"failed to parse YAML subscription: {exc}") from exc

    # Case 1: Standard Clash config with 'proxies:' key.
    if isinstance(data, dict) and "proxies" in data:
        proxies = data["proxies"] or []
        return [p for p in proxies if isinstance(p, dict) and p.get("name")]

    # Case 2: YAML is just a bare list of proxies (no top-level dict).
    if isinstance(data, list):
        log("subscription appears to be a bare proxy list (no top-level dict); "
            "treating the whole YAML as proxies", level=Level.NOTE)
        return [p for p in data if isinstance(p, dict) and p.get("name")]

    # Case 3: YAML is a dict but doesn't have 'proxies:' key.
    if isinstance(data, dict):
        for key in data.keys():
            if key.lower() in ["proxies", "proxy", "proxys"]:
                if isinstance(data[key], list):
                    log(f"subscription has no 'proxies:' key, but found '{key}:' instead; "
                        f"using that as the proxy list", level=Level.NOTE)
                    proxies = data[key] or []
                    return [p for p in proxies if isinstance(p, dict) and p.get("name")]

    raise ValueError(
        "subscription does not look like a Clash config "
        "(missing top-level 'proxies:' key and no alternative format detected). "
        f"YAML type: {type(data).__name__}, "
        f"preview: {str(data)[:200] if data else '(empty)'}"
    )
