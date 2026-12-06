"""Shared helpers used by every protocol converter in surge_protocols.py:
duration coercion, `[Proxy]` line parameter formatting, and the
test-timeout/TLS parameter builders most converters share. (Name
sanitizing and int coercion live in common.py.)

Split out of surge.py -- see that module's docstring for the overall
Clash -> Surge conversion picture.
"""
from __future__ import annotations

import re
from typing import Any

from .common import is_home_node

# Fallback `client-fingerprint` (Surge for Mac 6.13.0+), applied only when a
# node's own value maps to nothing. None leaves it to Surge, whose `auto` is
# the client it recommends (currently apple-26). Surge also derives the
# ALPN of a fingerprinted TLS-over-TCP connection itself (h2,http/1.1; just
# http/1.1 for HTTPS proxies and WebSocket), so no ALPN is backfilled here.
DEFAULT_CLIENT_FINGERPRINT: str | None = None

# Surge's own mapping of uTLS fingerprint names (Policy Overview, "Importing
# from Share Links") by browser family. Surge reproduces only these two
# ClientHellos; the others (firefox, golang, random, randomized...) mean
# `auto`, which is what leaving the parameter out gives.
_FINGERPRINT_BY_FAMILY: dict[str, str] = {
    "chrome": "chromium-155", "edge": "chromium-155", "android": "chromium-155",
    "360": "chromium-155", "qq": "chromium-155",
    "safari": "apple-26", "ios": "apple-26",
}
_SURGE_FINGERPRINTS: frozenset[str] = frozenset({"auto", "apple-26", "chromium-155", "none"})

# Surge has no dial timeout; its closest per-policy knob is `test-timeout`
# (whole seconds), which bounds the latency test. A node counts as "home
# broadband" -- and gets the longer value -- when its name contains
# common.HOME_NODE_MARKER.
DEFAULT_CONNECT_TIMEOUT_SECONDS: int | None = 5
HOME_CONNECT_TIMEOUT_SECONDS: int | None = 8


def duration_to_seconds(value: Any) -> int | None:
    """Coerce a bare number or a Go-style duration string ("30s") to a
    whole number of seconds, for Surge parameters that want a plain
    integer rather than a unit-suffixed duration string."""
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return int(value)
    match = re.match(r"^\s*(\d+)\s*s?\s*$", str(value))
    return int(match.group(1)) if match else None


def param_value(value: Any) -> str:
    """Render a parameter value for a Surge policy line. Values with a
    comma, space, or '=' are double-quoted (Surge's own quoting rule for
    parameter values containing the field separator)."""
    text = str(value)
    if any(ch in text for ch in (",", " ", "=")):
        escaped = text.replace('"', '\\"')
        return f'"{escaped}"'
    return text


def build_line(tag: str, ptype: str, server: str, port: int,
                params: list[tuple[str, Any]]) -> str:
    """Assemble one Surge `[Proxy]` declaration line:
    `Tag = type, host, port, key=value, ...`"""
    parts = [ptype, str(server), str(port)]
    for key, value in params:
        if value is None or value == "":
            continue
        if isinstance(value, bool):
            value = "true" if value else "false"
        parts.append(f"{key}={param_value(value)}")
    return f"{tag} = {', '.join(parts)}"


# ---------------------------------------------------------------------------
# Protocol converters
# ---------------------------------------------------------------------------

# QUIC-based policy types take no `tfo` parameter, default their ALPN to
# "h3", and ignore `client-fingerprint`.
_QUIC_PROTOCOLS: frozenset[str] = frozenset({"tuic", "hysteria2"})


def test_timeout_param(name: str) -> tuple[str, Any] | None:
    """`test-timeout`, split by node class -- see the constants above."""
    timeout = (HOME_CONNECT_TIMEOUT_SECONDS if is_home_node(name)
               else DEFAULT_CONNECT_TIMEOUT_SECONDS)
    return ("test-timeout", timeout) if timeout else None


def client_fingerprint(value: Any) -> str | None:
    """A Clash/uTLS `client-fingerprint` as Surge's `client-fingerprint`
    value, or None when Surge has nothing closer than its own `auto`.
    Surge's four values pass through; a uTLS identifier such as
    `hellochrome_120` maps by its browser name."""
    text = str(value or "").strip().lower()
    if text in _SURGE_FINGERPRINTS:
        return text
    family = re.sub(r"^hello", "", text)
    family = re.split(r"[_\-]", family, maxsplit=1)[0]
    return _FINGERPRINT_BY_FAMILY.get(family)


def ech_config(p: dict[str, Any]) -> str | None:
    """The ECHConfigList of a Clash `ech-opts` block (mihomo: `enable` +
    `config`), or None unless ECH is switched on with a config. Surge uses
    only a configured value; it never looks up the HTTPS DNS record."""
    opts = p.get("ech-opts")
    if not isinstance(opts, dict) or not opts.get("enable"):
        return None
    return str(opts.get("config") or "").strip() or None


def tls_params(p: dict[str, Any], *, is_quic: bool = False) -> list[tuple[str, Any]]:
    """Shared TLS parameters for every TLS-or-QUIC-TLS policy type:
    `sni`, `skip-cert-verify`, `alpn`, `ech-config`, and -- for TLS over
    TCP only, since QUIC types build their own ClientHello and ignore it --
    `client-fingerprint`. A node's own `alpn` passes through; an unset one
    stays unset, because Surge picks the ALPN itself (as the imitated client
    would over TCP, `h3` for tuic/hysteria2)."""
    out: list[tuple[str, Any]] = []
    sni = p.get("sni") or p.get("servername")
    if sni:
        out.append(("sni", sni))
    if "skip-cert-verify" in p:
        out.append(("skip-cert-verify", bool(p["skip-cert-verify"])))
    alpn = p.get("alpn")
    if alpn:
        alpn_list = alpn if isinstance(alpn, list) else [alpn]
        out.append(("alpn", ",".join(str(a) for a in alpn_list)))
    if not is_quic:
        fingerprint = (client_fingerprint(p.get("client-fingerprint"))
                       or DEFAULT_CLIENT_FINGERPRINT)
        if fingerprint:
            out.append(("client-fingerprint", fingerprint))
    ech = ech_config(p)
    if ech:
        out.append(("ech-config", ech))
    return out
