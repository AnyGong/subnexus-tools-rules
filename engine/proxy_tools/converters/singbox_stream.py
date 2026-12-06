"""Clash -> sing-box conversion for the TCP-stream-style protocols:
shadowsocks, vmess, vless, trojan.

Split out of singbox.py -- see that module's docstring for the overall
picture, and singbox_shared.py for the _tls_object()/_transport_object()/
to_int() helpers these converters build on.
"""
from __future__ import annotations

from typing import Any

from .common import to_int
from .singbox_shared import _tls_object, _transport_object

# Applied to shadowsocks/vmess/vless/trojan/snell (anytls has no such field).
DEFAULT_TCP_FAST_OPEN: bool | None = False


# Clash's `udp: false` is provider-stated capability ("this server can't
# relay UDP"), so it maps to sing-box's `network: tcp`. Without it sing-box
# defaults to both and fails at connect time instead of routing elsewhere.
# Only protocols whose outbound actually has a `network` field qualify --
# anytls and the QUIC protocols don't.
def udp_disabled_network_field(p: dict[str, Any]) -> dict[str, Any]:
    return {"network": "tcp"} if p.get("udp") is False else {}


def convert_shadowsocks(p: dict[str, Any]) -> dict[str, Any]:
    ob: dict[str, Any] = {
        "type": "shadowsocks",
        "server": p["server"],
        "server_port": to_int(p["port"]),
        "method": p["cipher"],
        "password": str(p["password"]),
    }
    ob.update(udp_disabled_network_field(p))
    if DEFAULT_TCP_FAST_OPEN is not None:
        ob["tcp_fast_open"] = DEFAULT_TCP_FAST_OPEN
    plugin = p.get("plugin")
    plugin_opts = p.get("plugin-opts") or {}
    if plugin in ("obfs", "obfs-local", "simple-obfs"):
        mode = plugin_opts.get("mode", "http")
        host = plugin_opts.get("host", "")
        ob["plugin"] = "obfs-local"
        ob["plugin_opts"] = f"obfs={mode};obfs-host={host}" if host else f"obfs={mode}"
    elif plugin == "v2ray-plugin":
        parts = [f"mode={plugin_opts.get('mode', 'websocket')}"]
        if plugin_opts.get("host"):
            parts.append(f"host={plugin_opts['host']}")
        if plugin_opts.get("path"):
            parts.append(f"path={plugin_opts['path']}")
        if plugin_opts.get("tls"):
            parts.append("tls")
        ob["plugin"] = "v2ray-plugin"
        ob["plugin_opts"] = ";".join(parts)
    return ob


# mihomo spells UDP-in-tunnel relay encoding `packet-encoding`, with older
# boolean shortcuts `xudp`/`packet-addr` on VMess; sing-box calls it
# `packet_encoding`.
def _packet_encoding_field(p: dict[str, Any]) -> dict[str, Any]:
    enc = p.get("packet-encoding")
    if not enc:
        if p.get("xudp"):
            enc = "xudp"
        elif p.get("packet-addr"):
            enc = "packetaddr"
    return {"packet_encoding": enc} if enc else {}


def convert_vmess(p: dict[str, Any]) -> dict[str, Any]:
    ob: dict[str, Any] = {
        "type": "vmess",
        "server": p["server"],
        "server_port": to_int(p["port"]),
        "uuid": p["uuid"],
        "security": p.get("cipher") or "auto",
        "alter_id": to_int(p.get("alterId", 0)),
    }
    ob.update(udp_disabled_network_field(p))
    ob.update(_packet_encoding_field(p))
    transport = _transport_object(p)
    if transport:
        ob["transport"] = transport
    tls = _tls_object(p)
    if tls:
        ob["tls"] = tls
    return ob


def convert_vless(p: dict[str, Any]) -> dict[str, Any]:
    ob: dict[str, Any] = {
        "type": "vless",
        "server": p["server"],
        "server_port": to_int(p["port"]),
        "uuid": p["uuid"],
    }
    if p.get("flow"):
        ob["flow"] = p["flow"]
    ob.update(udp_disabled_network_field(p))
    ob.update(_packet_encoding_field(p))
    transport = _transport_object(p)
    if transport:
        ob["transport"] = transport
    tls = _tls_object(p, force=True)
    if tls:
        ob["tls"] = tls
    return ob


def convert_trojan(p: dict[str, Any]) -> dict[str, Any]:
    ob: dict[str, Any] = {
        "type": "trojan",
        "server": p["server"],
        "server_port": to_int(p["port"]),
        "password": p["password"],
    }
    ob.update(udp_disabled_network_field(p))
    if DEFAULT_TCP_FAST_OPEN is not None:
        ob["tcp_fast_open"] = DEFAULT_TCP_FAST_OPEN
    transport = _transport_object(p)
    if transport:
        ob["transport"] = transport
    tls = _tls_object(p, force=True)
    if tls:
        ob["tls"] = tls
    return ob


