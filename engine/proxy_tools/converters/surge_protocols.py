"""Clash -> Surge conversion for shadowsocks, snell, vmess, vless, trojan,
tuic, hysteria2, anytls and socks5, plus CONVERTERS -- the protocol-name ->
converter dispatch table surge.py's convert_proxy() uses.

Split out of surge.py -- see that module's docstring for the overall
picture, and surge_shared.py for the build_line()/tls_params()/
test_timeout_param() helpers these converters build on.
"""
from __future__ import annotations

from typing import Any

from .common import as_list, to_int
from .surge_shared import build_line, duration_to_seconds, test_timeout_param, tls_params

# Applied to every TCP-based policy type (ss, vmess, trojan, snell,
# socks5). The QUIC types and anytls have no `tfo` parameter.
DEFAULT_TCP_FAST_OPEN: bool | None = True


def _timeout_params(name: str) -> list[tuple[str, Any]]:
    """`test-timeout` as a (possibly empty) parameter list, so callers can
    extend() unconditionally."""
    timeout = test_timeout_param(name)
    return [timeout] if timeout else []


# Clash `network` values carried over Surge's `ws` transport layer:
# WebSocket itself, and HTTPUpgrade as `ws` + `ws-http-upgrade` (Mac 6.12.0+).
_WS_NETWORKS: tuple[str, ...] = ("ws", "httpupgrade")


def _is_http_upgrade(p: dict[str, Any]) -> bool:
    """HTTPUpgrade is `network: httpupgrade`, or mihomo's WebSocket node
    with `ws-opts.v2ray-http-upgrade` set."""
    if str(p.get("network") or "").lower() == "httpupgrade":
        return True
    return bool((p.get("ws-opts") or {}).get("v2ray-http-upgrade"))


def _ws_params(p: dict[str, Any]) -> list[tuple[str, Any]]:
    """The `ws`/`ws-http-upgrade`/`ws-path`/`ws-headers` parameters of a
    WebSocket or HTTPUpgrade node."""
    http_upgrade = _is_http_upgrade(p)
    opts = ((p.get("httpupgrade-opts") if http_upgrade else None)
            or p.get("ws-opts") or {})
    params: list[tuple[str, Any]] = [("ws", True)]
    if http_upgrade:
        params.append(("ws-http-upgrade", True))
    if opts.get("path"):
        params.append(("ws-path", opts["path"]))
    headers = {str(k): v for k, v in (opts.get("headers") or {}).items()}
    if opts.get("host") and not any(k.lower() == "host" for k in headers):
        headers["Host"] = opts["host"]
    if headers:
        params.append(("ws-headers", "|".join(f"{k}:{v}" for k, v in headers.items())))
    return params


def convert_shadowsocks(name: str, p: dict[str, Any]) -> str:
    params: list[tuple[str, Any]] = [
        ("encrypt-method", p["cipher"]),
        ("password", str(p["password"])),
    ]
    if p.get("udp") is True:
        params.append(("udp-relay", True))
    if DEFAULT_TCP_FAST_OPEN is not None:
        params.append(("tfo", DEFAULT_TCP_FAST_OPEN))
    plugin = p.get("plugin")
    plugin_opts = p.get("plugin-opts") or {}
    if plugin in ("obfs", "obfs-local", "simple-obfs"):
        mode = plugin_opts.get("mode", "http")
        if mode not in ("http", "tls"):
            raise ValueError(f"shadowsocks obfs mode '{mode}' has no Surge "
                             f"equivalent (only http/tls are supported)")
        params.append(("obfs", mode))
        if plugin_opts.get("host"):
            params.append(("obfs-host", plugin_opts["host"]))
    elif plugin:
        raise ValueError(f"shadowsocks plugin '{plugin}' has no Surge equivalent "
                         f"(only simple-obfs http/tls is supported on the ss type)")
    params.extend(_timeout_params(name))
    return build_line(name, "ss", p["server"], to_int(p["port"]), params)


def convert_snell(name: str, p: dict[str, Any]) -> str:
    """Snell -> Surge `snell` policy.

    Surge supports client versions 1-6, so the reported version passes
    through unremapped (unlike the sing-box converter). obfs availability
    still depends on it: v1-3 accept http/tls, v4-5 http only, and v6
    accepts none -- it derives traffic shaping from the psk via `mode`.
    """
    raw_version = p.get("version")
    if raw_version is None:
        raise ValueError("snell node has no 'version' field; Surge requires an "
                         "explicit version (1-6) and guessing one risks a silent "
                         "handshake failure against the real server")
    version = to_int(raw_version)
    if version not in range(1, 7):
        raise ValueError(f"snell version {version} is outside Surge's supported "
                         f"range (1-6)")

    psk = str(p.get("psk") or "")
    if not psk:
        raise ValueError("snell node has no 'psk' (required by Surge)")

    params: list[tuple[str, Any]] = [("psk", psk), ("version", version)]
    if p.get("reuse") is not None:
        params.append(("reuse", bool(p["reuse"])))

    obfs_opts = p.get("obfs-opts") or {}
    mode = str(obfs_opts.get("mode") or p.get("obfs") or "").lower()
    if version == 6:
        if mode and mode != "none":
            raise ValueError("snell v6 does not support obfs (traffic shaping is "
                             "derived from the psk instead); this node sets an "
                             "obfs mode that Surge v6 has no parameter for")
        shaping_mode = p.get("snell-mode") or p.get("mode")
        if shaping_mode:
            params.append(("mode", shaping_mode))
    else:
        allowed = ("http", "tls") if version <= 3 else ("http",)
        if mode and mode not in ("none", *allowed):
            raise ValueError(f"snell obfs mode '{mode}' has no Surge equivalent "
                             f"for version {version} (allowed: {', '.join(allowed)})")
        if mode and mode != "none":
            params.append(("obfs", mode))
            host = obfs_opts.get("host") or p.get("obfs-host")
            if host:
                params.append(("obfs-host", host))

    params.extend(_timeout_params(name))
    return build_line(name, "snell", p["server"], to_int(p["port"]), params)


def convert_vmess(name: str, p: dict[str, Any]) -> str:
    """VMess -> Surge `vmess` policy.

    Surge's vmess carries traffic over plain TCP, WebSocket or HTTPUpgrade
    -- no grpc/h2 and no REALITY. A node using any of those is skipped
    rather than silently downgraded to TCP, which would dial a server that
    isn't listening for it.
    """
    network = str(p.get("network") or "").lower()
    if network not in ("", "tcp", *_WS_NETWORKS):
        raise ValueError(f"vmess transport '{network}' has no Surge equivalent "
                         f"(only a plain TCP connection, WebSocket ('ws') or "
                         f"HTTPUpgrade ('httpupgrade') are supported)")

    cipher = str(p.get("cipher") or "").lower()
    encrypt_method = cipher if cipher in ("aes-128-gcm", "chacha20-ietf-poly1305") else None

    params: list[tuple[str, Any]] = [("username", p["uuid"])]
    if encrypt_method:
        params.append(("encrypt-method", encrypt_method))
    # alterId > 0 signals a legacy non-AEAD server.
    params.append(("vmess-aead", to_int(p.get("alterId", 0)) == 0))

    tls_enabled = bool(p.get("tls"))
    if tls_enabled:
        params.append(("tls", True))
        params.extend(tls_params(p))

    if network in _WS_NETWORKS:
        params.extend(_ws_params(p))

    if DEFAULT_TCP_FAST_OPEN is not None:
        params.append(("tfo", DEFAULT_TCP_FAST_OPEN))
    params.extend(_timeout_params(name))
    return build_line(name, "vmess", p["server"], to_int(p["port"]), params)


_VLESS_FLOWS: frozenset[str] = frozenset({"xtls-rprx-vision", "xtls-rprx-vision-udp443"})

# Clash `xhttp-opts` keys with a Surge parameter; the padding, session and
# xmux tuning of Xray's server-checked `extra` settings is left to Surge's
# defaults, which match Xray's.
_XHTTP_PARAMS: tuple[tuple[str, str], ...] = (
    ("path", "xhttp-path"), ("host", "xhttp-host"), ("mode", "xhttp-mode"),
)


def convert_vless(name: str, p: dict[str, Any]) -> str:
    """VLESS -> Surge `vless` policy (Surge for Mac 6.12.0+).

    Surge's vless runs RAW (TCP), WebSocket, HTTPUpgrade, gRPC and XHTTP
    transports over no security, TLS or REALITY, plus the XTLS Vision flow
    and VLESS Encryption. An h2/http-opts transport or a legacy XTLS flow
    has no counterpart and is skipped rather than downgraded.
    """
    network = str(p.get("network") or "").lower()
    if network not in ("", "tcp", "raw", "grpc", "xhttp", *_WS_NETWORKS):
        raise ValueError(f"vless transport '{network}' has no Surge equivalent "
                         f"(supported: tcp, ws, httpupgrade, grpc, xhttp)")

    flow = str(p.get("flow") or "").lower()
    if flow and flow not in _VLESS_FLOWS:
        raise ValueError(f"vless flow '{flow}' has no Surge equivalent (only "
                         f"xtls-rprx-vision and xtls-rprx-vision-udp443)")

    reality = p.get("reality-opts") or {}
    if reality and not reality.get("public-key"):
        raise ValueError("vless node has reality-opts without a 'public-key'")
    encryption = str(p.get("encryption") or "")
    if encryption.lower() == "none":
        encryption = ""
    if network == "grpc" and not (p.get("tls") or reality):
        raise ValueError("vless over gRPC needs TLS or REALITY in Surge")

    params: list[tuple[str, Any]] = [("username", p["uuid"])]
    if flow:
        params.append(("flow", flow))
    if encryption:
        params.append(("encryption", encryption))

    tls = tls_params(p)
    if reality:
        # REALITY implies TLS, verifies the server itself (no skip-cert-verify)
        # and cannot be combined with ECH.
        params.append(("reality-public-key", reality["public-key"]))
        if reality.get("short-id"):
            params.append(("reality-short-id", reality["short-id"]))
        tls = [(k, v) for k, v in tls if k not in ("skip-cert-verify", "ech-config")]
        params.extend(tls)
    elif p.get("tls"):
        params.append(("tls", True))
        params.extend(tls)

    if network in _WS_NETWORKS:
        params.extend(_ws_params(p))
    elif network == "grpc":
        opts = p.get("grpc-opts") or {}
        params.append(("grpc", True))
        service = opts.get("grpc-service-name") or opts.get("service-name")
        if service:
            params.append(("grpc-service-name", service))
    elif network == "xhttp":
        opts = p.get("xhttp-opts") or {}
        params.append(("xhttp", True))
        params.extend((key, opts[field]) for field, key in _XHTTP_PARAMS if opts.get(field))
        headers = opts.get("headers") or {}
        if headers:
            params.append(("xhttp-headers", "|".join(f"{k}:{v}" for k, v in headers.items())))

    # HTTP/3 XHTTP runs over QUIC (alpn h3), which has no TCP fast open.
    over_quic = "h3" in (str(a) for a in as_list(p.get("alpn")))
    if DEFAULT_TCP_FAST_OPEN is not None and not over_quic:
        params.append(("tfo", DEFAULT_TCP_FAST_OPEN))
    params.extend(_timeout_params(name))
    return build_line(name, "vless", p["server"], to_int(p["port"]), params)


def convert_trojan(name: str, p: dict[str, Any]) -> str:
    """Trojan is always TLS in both Clash and Surge, so `tls_params` is
    applied unconditionally."""
    network = str(p.get("network") or "").lower()
    if network not in ("", "tcp", *_WS_NETWORKS):
        raise ValueError(f"trojan transport '{network}' has no Surge equivalent "
                         f"(only a plain TLS connection, WebSocket ('ws') or "
                         f"HTTPUpgrade ('httpupgrade') over TLS are supported)")

    params: list[tuple[str, Any]] = [("password", p["password"])]
    params.extend(tls_params(p))

    if network in _WS_NETWORKS:
        params.extend(_ws_params(p))

    if DEFAULT_TCP_FAST_OPEN is not None:
        params.append(("tfo", DEFAULT_TCP_FAST_OPEN))
    params.extend(_timeout_params(name))
    return build_line(name, "trojan", p["server"], to_int(p["port"]), params)


def convert_tuic(name: str, p: dict[str, Any]) -> str:
    """TUIC -> Surge `tuic` (v4, token auth) or `tuic-v5` (v5,
    uuid+password) policy.

    Surge exposes v4 and v5 as separate policy types with
    non-interchangeable auth fields. A node with a `uuid` is v5; one with
    only a `token` is v4. Both map onto a real policy type here, unlike
    the sing-box converter where v4 has no target at all.
    """
    uuid = p.get("uuid")
    token = p.get("token")
    if uuid:
        params: list[tuple[str, Any]] = [
            ("uuid", uuid),
            ("password", p.get("password") or ""),
        ]
        ptype = "tuic-v5"
    elif token:
        params = [("token", token)]
        ptype = "tuic"
    else:
        raise ValueError("tuic node has neither 'uuid' (v5) nor 'token' (v4); "
                         "Surge's tuic/tuic-v5 policies require one or the other")

    params.extend(tls_params(p, is_quic=True))
    params.extend(_timeout_params(name))
    return build_line(name, ptype, p["server"], to_int(p["port"]), params)


def convert_hysteria2(name: str, p: dict[str, Any]) -> str:
    """Hysteria 2 -> Surge `hysteria2` policy.

    Port hopping uses semicolon-separated ranges ("1234;5000-6000") here,
    not sing-box's colon-separated "start:end" list, so Clash's
    comma-joined `ports` field is reformatted rather than reused.
    """
    params: list[tuple[str, Any]] = [("password", p.get("password") or p.get("auth") or "")]

    down = p.get("down") or p.get("down-mbps")
    if down:
        params.append(("download-bandwidth", to_int(down)))

    ports_raw = p.get("ports")
    if ports_raw:
        ranges = [part.strip() for part in str(ports_raw).split(",") if part.strip()]
        if ranges:
            params.append(("port-hopping", ";".join(ranges)))
    hop_interval = p.get("hop-interval")
    if hop_interval:
        seconds = duration_to_seconds(hop_interval) or to_int(hop_interval)
        if seconds:
            params.append(("port-hopping-interval", seconds))

    obfs = str(p.get("obfs") or "").lower()
    obfs_password = p.get("obfs-password") or p.get("obfs_password") or ""
    if obfs == "salamander":
        params.append(("salamander-password", obfs_password))
    elif obfs and obfs != "none":
        raise ValueError(f"hysteria2 obfs type '{obfs}' has no Surge equivalent "
                         f"(only Salamander obfuscation is supported; Surge's "
                         f"'gecko-password' has no corresponding Clash field to "
                         f"read it from)")

    params.extend(tls_params(p, is_quic=True))
    params.extend(_timeout_params(name))
    return build_line(name, "hysteria2", p["server"], to_int(p["port"]), params)


def convert_anytls(name: str, p: dict[str, Any]) -> str:
    """AnyTLS (Surge for Mac 6.4.3+) is always TLS. Surge's policy takes
    only `password` and `reuse`; the sing-box idle-session tuning has no
    equivalent here."""
    params: list[tuple[str, Any]] = [("password", p["password"])]
    params.extend(tls_params(p))
    if p.get("reuse") is not None:
        params.append(("reuse", bool(p["reuse"])))
    params.extend(_timeout_params(name))
    return build_line(name, "anytls", p["server"], to_int(p["port"]), params)


def convert_socks(name: str, p: dict[str, Any]) -> str:
    ptype = "socks5-tls" if p.get("tls") else "socks5"
    params: list[tuple[str, Any]] = []
    if p.get("username"):
        params.append(("username", p["username"]))
    if p.get("password"):
        params.append(("password", p["password"]))
    if p.get("udp") is True:
        params.append(("udp-relay", True))
    if ptype == "socks5-tls":
        params.extend(tls_params(p))
    params.extend(_timeout_params(name))
    return build_line(name, ptype, p["server"], to_int(p["port"]), params)


CONVERTERS = {
    "ss": convert_shadowsocks,
    "shadowsocks": convert_shadowsocks,
    "snell": convert_snell,
    "vmess": convert_vmess,
    "vless": convert_vless,
    "trojan": convert_trojan,
    "tuic": convert_tuic,
    "hysteria2": convert_hysteria2,
    "anytls": convert_anytls,
    "socks5": convert_socks,
    "socks": convert_socks,
}
