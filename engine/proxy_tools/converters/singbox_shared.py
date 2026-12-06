"""Shared helpers used by every protocol converter in singbox_stream.py
and singbox_protocols.py: building a protocol's "tls"/"transport"
sub-objects from the source Clash fields most of them share. (Name
sanitizing and int/list coercion live in common.py.)

Split out of singbox.py -- see that module's docstring for the overall
Clash -> sing-box conversion picture.
"""
from __future__ import annotations

from typing import Any

from .common import as_list, to_int

# Fallbacks applied only when a node doesn't specify its own value.
DEFAULT_UTLS_FINGERPRINT: str | None = "chrome"
DEFAULT_TLS_ALPN: list[str] = []


# QUIC-based outbound types handshake through quic-go's embedded TLS 1.3
# stack, not sing-box's pluggable TCP-TLS dialer. `utls`/`reality` are
# TCP-TLS-only and break the handshake when attached to one of these, and
# the ALPN default is written with TCP-TLS in mind -- so neither is ever
# auto-applied to a QUIC protocol.
_QUIC_PROTOCOLS: frozenset[str] = frozenset({"hysteria", "hysteria2", "tuic"})


def _tls_object(p: dict[str, Any], *, force: bool = False,
                protocol: str | None = None) -> dict[str, Any] | None:
    """Build a sing-box `tls` object from Clash TLS-ish fields.
    `force=True` is used for protocols that are always TLS at the wire
    level (trojan, vless, hysteria/hysteria2, tuic, anytls) even if the
    Clash node happens not to set an explicit `tls: true` flag.

    A node's own explicit value always wins over the module defaults.
    When `protocol` names a QUIC protocol, `utls`/`reality` are never
    emitted and the ALPN default is not backfilled -- though an explicit
    node-level `alpn` still passes through.
    """
    is_quic = protocol in _QUIC_PROTOCOLS
    has_reality = bool(p.get("reality-opts")) and not is_quic
    if not force and not p.get("tls") and not has_reality:
        return None
    tls: dict[str, Any] = {"enabled": True}
    sni = p.get("sni") or p.get("servername")
    if sni:
        tls["server_name"] = sni
    if "skip-cert-verify" in p:
        tls["insecure"] = bool(p["skip-cert-verify"])
    alpn = p.get("alpn") or (None if is_quic else DEFAULT_TLS_ALPN)
    if alpn:
        tls["alpn"] = as_list(alpn)
    if not is_quic:
        fp = p.get("client-fingerprint") or DEFAULT_UTLS_FINGERPRINT
        if fp:
            tls["utls"] = {"enabled": True, "fingerprint": fp}
        reality = p.get("reality-opts") or {}
        if reality:
            reality_obj: dict[str, Any] = {"enabled": True}
            if reality.get("public-key"):
                reality_obj["public_key"] = reality["public-key"]
            if reality.get("short-id"):
                reality_obj["short_id"] = reality["short-id"]
            tls["reality"] = reality_obj
    return tls


def _transport_object(p: dict[str, Any]) -> dict[str, Any] | None:
    """Build a sing-box `transport` object (ws/grpc/http/httpupgrade) from
    Clash `network` + `*-opts` fields."""
    network = str(p.get("network") or "").lower()
    if network == "ws":
        opts = p.get("ws-opts") or {}
        t: dict[str, Any] = {"type": "ws"}
        if opts.get("path"):
            t["path"] = opts["path"]
        headers = opts.get("headers") or {}
        if headers:
            t["headers"] = {str(k): str(v) for k, v in headers.items()}
        if opts.get("max-early-data"):
            t["max_early_data"] = to_int(opts["max-early-data"])
        if opts.get("early-data-header-name"):
            t["early_data_header_name"] = opts["early-data-header-name"]
        return t
    if network == "grpc":
        opts = p.get("grpc-opts") or {}
        svc = opts.get("grpc-service-name") or opts.get("service-name")
        t = {"type": "grpc"}
        if svc:
            t["service_name"] = svc
        return t
    if network in ("http", "h2"):
        opts = p.get("http-opts") or p.get("h2-opts") or {}
        t = {"type": "http"}
        host = opts.get("host")
        if host:
            t["host"] = as_list(host)
        path = opts.get("path")
        if path:
            t["path"] = path[0] if isinstance(path, list) else path
        return t
    if network == "httpupgrade":
        opts = p.get("httpupgrade-opts") or {}
        t = {"type": "httpupgrade"}
        if opts.get("path"):
            t["path"] = opts["path"]
        if opts.get("host"):
            t["host"] = opts["host"]
        return t
    return None
