"""Clash -> sing-box conversion for hysteria, hysteria2, tuic, anytls,
socks and snell, plus CONVERTERS -- the protocol-name -> converter
dispatch table singbox.py's convert_proxy() uses.

Split out of singbox.py -- see that module's docstring for the overall
picture, singbox_shared.py for the _tls_object()/to_int() helpers these
converters build on, and singbox_stream.py for the TCP-stream-style
protocols (shadowsocks/vmess/vless/trojan).
"""
from __future__ import annotations

from typing import Any

from ..console import log, Level
from .common import to_int
from .singbox_shared import _tls_object
from .singbox_stream import (DEFAULT_TCP_FAST_OPEN, udp_disabled_network_field,
                             convert_shadowsocks, convert_trojan, convert_vless, convert_vmess)

# AnyTLS session-pool tuning; a node's own value always wins.
DEFAULT_ANYTLS_IDLE_CHECK_INTERVAL: str | None = "30s"
DEFAULT_ANYTLS_IDLE_TIMEOUT: str | None = "60s"
DEFAULT_ANYTLS_MIN_IDLE_SESSION: int | None = 2


def _hysteria_port_hop_fields(p: dict[str, Any]) -> dict[str, Any]:
    """Map Clash `ports`/`hop-interval` to sing-box `server_ports`/
    `hop_interval`. mihomo writes comma-joined dash-ranges
    ("1000-2000,3000-4000"); sing-box wants colon-separated "start:end"
    strings, so a bare port becomes "port:port". `hop-interval` is bare
    seconds in Clash and a Go duration string in sing-box."""
    out: dict[str, Any] = {}
    ports_raw = p.get("ports")
    if ports_raw:
        ranges = []
        for part in str(ports_raw).split(","):
            part = part.strip()
            if not part:
                continue
            if ":" not in part:
                part = part.replace("-", ":", 1) if "-" in part else f"{part}:{part}"
            ranges.append(part)
        if ranges:
            out["server_ports"] = ranges
    hop_interval = p.get("hop-interval")
    if hop_interval:
        out["hop_interval"] = (f"{hop_interval}s" if isinstance(hop_interval, (int, float))
                               else str(hop_interval))
    return out


def _bandwidth_fields(p: dict[str, Any]) -> dict[str, Any]:
    """Clash `up`/`down` (or `up-mbps`/`down-mbps`) -> sing-box
    `up_mbps`/`down_mbps`, each only when the node sets it."""
    out: dict[str, Any] = {}
    up = p.get("up") or p.get("up-mbps")
    down = p.get("down") or p.get("down-mbps")
    if up:
        out["up_mbps"] = to_int(up)
    if down:
        out["down_mbps"] = to_int(down)
    return out


def _duration_or(value: Any, default: str | None) -> str | None:
    """A bare number of seconds becomes a Go duration string (15 -> "15s");
    a string passes through; unset/empty falls back to `default`."""
    return (f"{value}s" if isinstance(value, (int, float)) else value) or default


def convert_hysteria2(p: dict[str, Any]) -> dict[str, Any]:
    ob: dict[str, Any] = {
        "type": "hysteria2",
        "server": p["server"],
        "server_port": to_int(p["port"]),
        "password": p.get("password") or p.get("auth") or "",
    }
    ob.update(_hysteria_port_hop_fields(p))
    ob.update(_bandwidth_fields(p))
    obfs = p.get("obfs")
    if obfs:
        ob["obfs"] = {
            "type": obfs,
            "password": p.get("obfs-password") or p.get("obfs_password") or "",
        }
    tls = _tls_object(p, force=True, protocol="hysteria2")
    if tls:
        ob["tls"] = tls
    return ob


def convert_hysteria(p: dict[str, Any]) -> dict[str, Any]:
    """Hysteria v1 (Clash `type: hysteria`)."""
    ob: dict[str, Any] = {
        "type": "hysteria",
        "server": p["server"],
        "server_port": to_int(p["port"]),
    }
    ob.update(_hysteria_port_hop_fields(p))
    auth = p.get("auth-str") or p.get("auth_str") or p.get("auth")
    if auth:
        ob["auth_str"] = auth
    ob.update(_bandwidth_fields(p))
    if p.get("obfs"):
        ob["obfs"] = p["obfs"]
    tls = _tls_object(p, force=True, protocol="hysteria")
    if tls:
        ob["tls"] = tls
    return ob


def convert_tuic(p: dict[str, Any]) -> dict[str, Any]:
    """TUIC (Clash `type: tuic`) -> sing-box `tuic` outbound.

    sing-box only implements TUIC v5 (uuid + password); there is no v4
    token-auth code path. A node with no 'uuid' is skipped rather than
    emitted with an empty one, which would fail `sing-box check` for the
    whole config rather than just this node.
    """
    uuid = p.get("uuid")
    if not uuid:
        raise ValueError("tuic node has no 'uuid' field; sing-box's tuic outbound "
                         "only implements the TUIC v5 protocol (uuid+password) -- "
                         "a token-only TUIC v4 node has no sing-box equivalent and "
                         "emitting an empty uuid would fail `sing-box check` for "
                         "the whole config, not just this node")
    ob: dict[str, Any] = {
        "type": "tuic",
        "server": p["server"],
        "server_port": to_int(p["port"]),
        "uuid": uuid,
        "password": p.get("password") or p.get("token") or "",
    }
    cc = p.get("congestion-controller") or p.get("congestion-control")
    if cc:
        ob["congestion_control"] = cc
    udp_mode = p.get("udp-relay-mode")
    if udp_mode:
        ob["udp_relay_mode"] = udp_mode
    tls = _tls_object(p, force=True, protocol="tuic")
    if tls:
        ob["tls"] = tls
    return ob


def convert_anytls(p: dict[str, Any]) -> dict[str, Any]:
    ob: dict[str, Any] = {
        "type": "anytls",
        "server": p["server"],
        "server_port": to_int(p["port"]),
        "password": p["password"],
    }
    tls = _tls_object(p, force=True)
    if tls:
        ob["tls"] = tls
    # Session-pool tuning: node's own Clash field always wins; the
    # defaults above only backfill what the subscription doesn't set.
    idle_check = _duration_or(p.get("idle-session-check-interval"),
                              DEFAULT_ANYTLS_IDLE_CHECK_INTERVAL)
    if idle_check:
        ob["idle_session_check_interval"] = idle_check
    idle_timeout = _duration_or(p.get("idle-session-timeout"), DEFAULT_ANYTLS_IDLE_TIMEOUT)
    if idle_timeout:
        ob["idle_session_timeout"] = idle_timeout
    min_idle = p.get("min-idle-session")
    if min_idle is None:
        min_idle = DEFAULT_ANYTLS_MIN_IDLE_SESSION
    if min_idle is not None:
        ob["min_idle_session"] = to_int(min_idle)
    return ob


def convert_socks(p: dict[str, Any]) -> dict[str, Any]:
    ob: dict[str, Any] = {
        "type": "socks",
        "server": p["server"],
        "server_port": to_int(p["port"]),
    }
    ob.update(udp_disabled_network_field(p))
    if p.get("username"):
        ob["username"] = p["username"]
    if p.get("password"):
        ob["password"] = p["password"]
    if p.get("version"):
        ob["version"] = str(p["version"])
    return ob


def convert_snell(p: dict[str, Any]) -> dict[str, Any]:
    """Snell (Clash `type: snell`) -> sing-box `snell` outbound.

    Two constraints from sing-box's schema:

    - The outbound only speaks wire version 4 or 6. v5 is treated as
      identical to v4, so both map to `"version": 4`. v1-v3 cannot be
      dialed at all and are skipped rather than forced to 4, which would
      fail the handshake outright.
    - v4 supports HTTP obfuscation (obfs_mode/obfs_host); v6 drops it for
      a `mode` traffic-shaping field and requires a 12-255 byte psk. A v4
      node with an obfs mode other than none/http is skipped rather than
      emitted with the obfuscation silently dropped.
    """
    raw_version = p.get("version")
    if raw_version is None:
        raise ValueError("snell node has no 'version' field; sing-box requires an "
                         "explicit wire version and guessing one risks a silent "
                         "handshake failure against the real server")
    version = to_int(raw_version)
    if version in (4, 5):
        sb_version = 4  # sing-box treats v4 and v5 as the same wire protocol
    elif version == 6:
        sb_version = 6
    else:
        raise ValueError(f"snell version {version} has no sing-box outbound "
                         f"equivalent (only wire versions 4/5/6 can be dialed as "
                         f"a client; 1-3 are not implemented)")

    psk = str(p.get("psk") or "")
    if not psk:
        raise ValueError("snell node has no 'psk' (required by sing-box)")

    ob: dict[str, Any] = {
        "type": "snell",
        "server": p["server"],
        "server_port": to_int(p["port"]),
        "version": sb_version,
        "psk": psk,
    }
    if DEFAULT_TCP_FAST_OPEN is not None:
        ob["tcp_fast_open"] = DEFAULT_TCP_FAST_OPEN
    ob.update(udp_disabled_network_field(p))
    if p.get("reuse") is not None:
        ob["reuse"] = bool(p["reuse"])

    obfs_opts = p.get("obfs-opts") or {}
    mode = str(obfs_opts.get("mode") or p.get("obfs") or "").lower()
    if sb_version == 4:
        if mode and mode not in ("none", "http"):
            raise ValueError(f"snell obfs mode '{mode}' has no sing-box v4 "
                             f"equivalent (only none/http are implemented)")
        if mode == "http":
            ob["obfs_mode"] = "http"
            host = obfs_opts.get("host") or p.get("obfs-host")
            if host:
                ob["obfs_host"] = host
    else:  # v6 replaces HTTP obfs with a traffic-shaping "mode"
        if len(psk) < 12:
            log(f"snell v6 psk is shorter than sing-box's required 12 bytes; "
                f"the real binary will reject this outbound at validation time",
                level=Level.WARNING)
        shaping_mode = p.get("snell-mode") or p.get("mode")
        if shaping_mode:
            ob["mode"] = shaping_mode

    return ob


CONVERTERS = {
    "ss": convert_shadowsocks,
    "shadowsocks": convert_shadowsocks,
    "vmess": convert_vmess,
    "vless": convert_vless,
    "trojan": convert_trojan,
    "hysteria2": convert_hysteria2,
    "hysteria": convert_hysteria,
    "tuic": convert_tuic,
    "anytls": convert_anytls,
    "socks5": convert_socks,
    "socks": convert_socks,
    "snell": convert_snell,
}
