"""Clash proxy dict -> sing-box (v1.14.0) outbound object.

Protocol conversion only: no node naming, no grouping, no file output.
See proxy/outputs.py for that.

Supported: shadowsocks, vmess, vless, trojan, hysteria, hysteria2, tuic,
anytls, socks, snell -- one conversion function per protocol, split
across sibling modules:
    common.py             sanitize_name()/to_int()/as_list() and the
                          dispatch skeleton shared with the Surge side
    singbox_shared.py     the _tls_object()/_transport_object() helpers
                          most converters build on
    singbox_stream.py     shadowsocks/vmess/vless/trojan
    singbox_protocols.py  hysteria, hysteria2, tuic, anytls, socks,
                          snell, plus CONVERTERS -- the protocol-name ->
                          converter dispatch table convert_proxy() below
                          uses

This module keeps only the sing-box-specific dispatch (convert_proxy())
and the per-client tunables. Clash YAML parsing lives in clash.py.
"""
from __future__ import annotations

from typing import Any

from .common import convert_with, is_home_node
from .common import sanitize_name as _sanitize
from .singbox_protocols import CONVERTERS

# Why a protocol has no sing-box outbound at all; surfaced in skip logs.
TRULY_UNSUPPORTED_NOTE: dict[str, str] = {
    "direct": "not a real proxy protocol",
    "ssr": (
        "ShadowsocksR has no sing-box outbound at all (confirmed as of "
        "v1.14.0; only obfs-local/v2ray-plugin SIP003 plugins are "
        "supported on the shadowsocks outbound, not SSR's own "
        "obfs/protocol layer)"
    ),
    "wireguard": (
        "the wireguard outbound was removed in sing-box 1.13.0; v1.14.0 "
        "only supports it as an 'endpoint' (a different top-level config "
        "section this converter doesn't manage), on top of needing local "
        "interface/key config this converter does not have; add manually "
        "if needed"
    ),
}

# Clash protocol names to always skip.
SKIP_PROTOCOLS: set[str] = set()

# Per-outbound connect_timeout, split by node class: a node counts as
# "home broadband" when its tag contains common.HOME_NODE_MARKER.
DEFAULT_CONNECT_TIMEOUT: str | None = "5s"
HOME_CONNECT_TIMEOUT: str | None = "8s"


def convert_proxy(name: str, p: dict[str, Any]) -> dict[str, Any] | None:
    """Return a sing-box outbound object (dict, JSON-serializable), or
    None if the node can't/shouldn't be represented."""
    ob = convert_with(name, p, client="sing-box", converters=CONVERTERS,
                      skip_protocols=SKIP_PROTOCOLS,
                      unsupported_notes=TRULY_UNSUPPORTED_NOTE,
                      invoke=lambda conv: conv(p))
    if ob is None:
        return None
    if "connect_timeout" not in ob:
        timeout = HOME_CONNECT_TIMEOUT if is_home_node(name) else DEFAULT_CONNECT_TIMEOUT
        if timeout:
            ob["connect_timeout"] = timeout
    return {"tag": name, **ob}


def sanitize_name(name: Any) -> str:
    """A Clash proxy name as a sing-box outbound `tag`: commas become
    full-width look-alikes, newlines collapse."""
    return _sanitize(name)
