"""Helpers shared by the sing-box and Surge converters.

    sanitize_name()   the one node-name sanitizer (naming.py uses it too)
    to_int()/as_list() tolerant coercion for loosely-typed Clash fields
    is_home_node()    the "家宽" (home broadband) name marker both formats
                      use to pick a longer connect/test timeout
    convert_with()    the protocol-agnostic convert_proxy() skeleton: skip
                      rules, dispatch, and the KeyError/ValueError guard

Pure: no config reading, no file output.
"""
from __future__ import annotations

import re
from typing import Any, Callable, Mapping

from ..console import log, Level

# A node whose name contains this counts as "home broadband" and gets the
# longer per-client timeout (sing-box connect_timeout / Surge test-timeout).
HOME_NODE_MARKER = "家宽"


def sanitize_name(name: Any, *, escape_equals: bool = False) -> str:
    """Make a raw proxy/subscription name safe as a single output field:
    strip whitespace, collapse newlines, and swap `,` (and `=` when
    escape_equals is set, for Surge's `key=value` syntax) for full-width
    look-alikes so they can't be mistaken for a field separator."""
    text = str(name).strip()
    text = text.replace(",", "，")
    if escape_equals:
        text = text.replace("=", "＝")
    return text.replace("\n", " ").replace("\r", "")


def is_home_node(name: str, marker: str = HOME_NODE_MARKER) -> bool:
    return bool(marker) and marker in name


def to_int(value: Any, default: int = 0) -> int:
    """Best-effort int coercion for fields that sometimes arrive as
    strings with units attached (e.g. "100 Mbps"). Never raises -- an
    int/float that can't convert cleanly (NaN, +/-inf) falls through to
    the same string-coercion path as everything else, so a single
    malformed field degrades to `default` instead of crashing the whole
    conversion (see convert_with()'s KeyError/ValueError-only guard)."""
    if isinstance(value, (int, float)):
        try:
            return int(value)
        except (ValueError, OverflowError):
            pass
    digits = re.sub(r"[^\d]", "", str(value or ""))
    return int(digits) if digits else default


def as_list(value: Any) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def convert_with(name: str, p: dict[str, Any], *, client: str,
                 converters: Mapping[str, Callable[..., Any]],
                 skip_protocols: set[str],
                 unsupported_notes: Mapping[str, str],
                 invoke: Callable[[Callable[..., Any]], Any]) -> Any | None:
    """Shared body of both convert_proxy() functions.

    Returns whatever `invoke(converter)` returns, or None when the node
    can't/shouldn't be represented (logged; never raises). `client` is the
    human name used in skip logs ("sing-box"/"Surge")."""
    ptype = str(p.get("type", "")).lower()
    if not ptype:
        # No "type" is virtually always a provider's informational display
        # entry (traffic/expiry text in "name"), not a real proxy.
        log(f"skip '{name}': no 'type' field (informational/display-only entry, not a proxy)",
            level=Level.DEBUG)
        return None
    if ptype in skip_protocols:
        log(f"skip '{name}': protocol '{ptype}' is in SKIP_PROTOCOLS", level=Level.DEBUG)
        return None
    conv = converters.get(ptype)
    if conv is None:
        reason = unsupported_notes.get(ptype)
        if reason:
            log(f"skip '{name}': protocol '{ptype}' is not supported by {client} "
                f"({reason})", level=Level.DEBUG)
        else:
            log(f"skip '{name}': protocol '{ptype}' has no converter (not implemented "
                f"here, or a typo in the subscription)", level=Level.WARNING)
        return None
    try:
        return invoke(conv)
    except KeyError as exc:
        log(f"skip '{name}': missing required field {exc}", level=Level.WARNING)
    except ValueError as exc:
        log(f"skip '{name}': {exc}", level=Level.WARNING)
    return None
