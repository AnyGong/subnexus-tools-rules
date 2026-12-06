"""Clash proxy dict -> Surge `[Proxy]` policy line.

Protocol conversion only: no node naming, no grouping, no file output.
See proxy/outputs.py for that.

Line formats follow Surge's documented proxy-policy syntax
(https://manual.nssurge.com/policies/*), for Surge for Mac 6.13.x.
Concepts with no Surge equivalent (anytls idle-session tuning, the xhttp
padding/xmux tuning) are simply not applied.

Supported: shadowsocks (ss), snell, vmess, vless (REALITY, Vision, XHTTP),
trojan, tuic (v4 token auth as `tuic`, v5 uuid+password as `tuic-v5`),
hysteria2, anytls, socks5. Hysteria v1, ShadowsocksR and WireGuard are
skipped -- see TRULY_UNSUPPORTED_NOTE. One conversion function per
protocol, split across sibling modules:
    common.py           sanitize_name()/to_int() and the dispatch
                        skeleton shared with the sing-box side
    surge_shared.py     the build_line()/tls_params()/test_timeout_param()
                        helpers most converters build on
    surge_protocols.py  every protocol's own converter, plus
                        CONVERTERS -- the protocol-name -> converter
                        dispatch table convert_proxy() below uses

This module keeps only the Surge-specific dispatch (convert_proxy()).
Clash YAML parsing lives in clash.py.
"""
from __future__ import annotations

from typing import Any

from .common import convert_with
from .common import sanitize_name as _sanitize
from .surge_protocols import CONVERTERS

# Clash protocol names to always skip. anytls was one while the target was
# Surge for Mac 5.7.6, which has no such policy (it arrived in 6.4.3).
SKIP_PROTOCOLS: set[str] = set()

# Why a protocol has no Surge policy type; surfaced in skip logs. Note
# hysteria v1 DOES have a sing-box outbound -- it's a Surge-only gap.
TRULY_UNSUPPORTED_NOTE: dict[str, str] = {
    "direct": "not a real proxy protocol",
    "ssr": (
        "ShadowsocksR has no Surge proxy-policy type at all -- Surge's "
        "documented policy types are http/https/socks5/socks5-tls/ss/"
        "snell/vmess/vless/trojan plus tuic/hysteria2/anytls; there is no "
        "'ssr' or SSR-flavoured obfs on the ss type"
    ),
    "wireguard": (
        "Surge does support WireGuard, but as a separate top-level "
        "[WireGuard] section + a 'wireguard' policy referencing it, not "
        "a single-line [Proxy] declaration like every other protocol "
        "here -- out of scope for this per-node converter"
    ),
    "hysteria": (
        "Surge only implements Hysteria 2 ('hysteria2' policy type); "
        "the original Hysteria v1 wire protocol has no Surge policy type"
    ),
}


def convert_proxy(name: str, p: dict[str, Any]) -> str | None:
    """Return one Surge `[Proxy]` line, or None if the node can't/shouldn't
    be represented."""
    return convert_with(name, p, client="Surge", converters=CONVERTERS,
                        skip_protocols=SKIP_PROTOCOLS,
                        unsupported_notes=TRULY_UNSUPPORTED_NOTE,
                        invoke=lambda conv: conv(name, p))


def sanitize_name(name: Any) -> str:
    """A Clash proxy name as a Surge policy name: "," and "=" would be
    parsed as separators, so both become full-width look-alikes; newlines
    collapse."""
    return _sanitize(name, escape_equals=True)
