"""Interface-binding post-processing for the assemble stage: when
settings.json sets "network_interface_binding": {"direct": ..., "proxy":
...}, extra dist/ files are written -- one per built platform -- copies
of the already-merged content with an interface stamped onto the direct
outbound/policy and onto every real proxy node. mihomo has no per-node
concept of "direct" vs "proxy" outbound, so its variant instead sets a
top-level "interface-name" (the default, covering DIRECT) and adds an
"override: interface-name" block to every proxy-providers entry (covering
every node that provider imports).

Best-effort and additive: a missing or malformed setting only skips this
step (see load_network_interface_binding()); the main outputs never
depend on it. assemble/pipeline.py calls into this module from main() once
both halves are merged.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .mihomo import _KEY_RE, _block_end, _find_key
from ..console import log, Level
from ..file_io import read_json


# ===========================================================================
# Interface binding
#
# Best-effort, additive post-processing: when settings.json sets
# "network_interface_binding": {"direct": ..., "proxy": ...}, two extra
# dist/ files are written, copies of the already-merged content with an
# interface stamped onto the direct outbound/policy and onto every real
# proxy node. A missing or malformed setting only skips this step; the
# main outputs don't depend on it.
# ===========================================================================

def load_network_interface_binding(settings_path: Path) -> tuple[str, str] | None:
    """Returns (direct_iface, proxy_iface), or None -- logged as an ERROR,
    not fatal -- when the file is missing/unparseable or either value
    isn't a non-empty string."""
    data = read_json(settings_path)
    if data is None:
        log(f"skipping interface-binding outputs ({settings_path} missing/unreadable)",
            level=Level.ERROR)
        return None
    if not isinstance(data, dict):
        log(f"{settings_path} does not contain a JSON object at its top level -- "
            f"skipping interface-binding outputs", level=Level.ERROR)
        return None

    binding = data.get("network_interface_binding")
    if not isinstance(binding, dict):
        log(f"{settings_path} has no 'network_interface_binding' object -- "
            f"skipping interface-binding outputs", level=Level.ERROR)
        return None

    direct_iface = binding.get("direct")
    proxy_iface = binding.get("proxy")
    if not isinstance(direct_iface, str) or not direct_iface:
        log(f"{settings_path}'s 'network_interface_binding.direct' is not a "
            f"non-empty string -- skipping interface-binding outputs", level=Level.ERROR)
        return None
    if not isinstance(proxy_iface, str) or not proxy_iface:
        log(f"{settings_path}'s 'network_interface_binding.proxy' is not a "
            f"non-empty string -- skipping interface-binding outputs", level=Level.ERROR)
        return None

    return direct_iface, proxy_iface


def interface_binding_filenames(direct_iface: str, proxy_iface: str) -> tuple[str, str, str]:
    """dist/ filenames for the interface-bound singbox/surge/mihomo outputs."""
    return (
        f"singbox-{direct_iface}-{proxy_iface}.json",
        f"surge-{direct_iface}-{proxy_iface}.conf",
        f"mihomo-{direct_iface}-{proxy_iface}.yaml",
    )


# Outbound types that are groups or special entries rather than a concrete
# subscription proxy node. Adjust this set and the "invalid" checks below
# if proxy/outputs.py's conventions for groups/placeholders ever change.
_SINGBOX_NON_PROXY_TYPES = {"direct", "block", "dns", "selector", "urltest", "loadbalance"}


def _is_real_proxy_outbound(outbound: Any) -> bool:
    """Best-effort "is this a real subscription proxy node", as opposed to
    a group, a special outbound, or one marked invalid."""
    if not isinstance(outbound, dict):
        return False
    ob_type = outbound.get("type")
    if not isinstance(ob_type, str) or ob_type in _SINGBOX_NON_PROXY_TYPES:
        return False
    if outbound.get("invalid") is True:
        return False
    tag = outbound.get("tag")
    if isinstance(tag, str) and "invalid" in tag.lower():
        return False
    return True


def apply_singbox_interface_binding(singbox_doc: dict[str, Any], direct_iface: str,
                                    proxy_iface: str) -> dict[str, Any]:
    """A copy of the merged document with "bind_interface" added:
    direct_iface on the outbound with type=="direct" and tag=="direct",
    proxy_iface on every other real proxy node."""
    doc = json.loads(json.dumps(singbox_doc))  # JSON-safe deep copy
    outbounds = doc.get("outbounds", [])
    if not isinstance(outbounds, list):
        return doc

    direct_found = False
    proxy_bound = 0
    for outbound in outbounds:
        if not isinstance(outbound, dict):
            continue
        if outbound.get("type") == "direct" and outbound.get("tag") == "direct":
            outbound["bind_interface"] = direct_iface
            direct_found = True
        elif _is_real_proxy_outbound(outbound):
            outbound["bind_interface"] = proxy_iface
            proxy_bound += 1

    if not direct_found:
        log("no outbound with type=='direct' and tag=='direct' found -- "
            "direct-interface binding not applied", level=Level.WARNING)
    log(f"interface-binding: bound {proxy_bound} proxy outbound(s) to "
        f"'{proxy_iface}'" + (f", direct outbound to '{direct_iface}'" if direct_found else ""),
        level=Level.NOTE)
    return doc


def apply_surge_interface_binding(content: str, direct_iface: str, proxy_iface: str) -> str:
    """surge.conf content with a DIRECT override inserted below "[Proxy]"
    and ",interface={proxy_iface}" appended to every real proxy node line.

    A line whose policy is itself "direct"/"DIRECT" is skipped: those are
    the direct-connect placeholders (invalid/subscribe node matches, the
    LatestUpdate line) and are meant to go straight out, not through the
    proxy interface.

    Assumes every other non-empty, non-comment "name = ..." line in
    [Proxy] is a real node.
    """
    lines = content.splitlines()
    out: list[str] = []
    in_proxy_section = False
    bound = 0

    for line in lines:
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            in_proxy_section = stripped == "[Proxy]"
            out.append(line)
            if in_proxy_section:
                out.append(f"DIRECT = direct, interface = {direct_iface}")
            continue

        if (in_proxy_section and stripped and not stripped.startswith("#")
                and not stripped.startswith(";") and "=" in stripped):
            name, _, rest = stripped.partition("=")
            name = name.strip().lower()
            policy = rest.split(",", 1)[0].strip().lower()
            if name == "direct" or policy == "direct":
                out.append(line)
                continue
            out.append(line.rstrip("\n") + f",interface={proxy_iface}")
            bound += 1
            continue

        out.append(line)

    log(f"interface-binding: bound {bound} proxy node(s) in [Proxy] to "
        f"'{proxy_iface}', added DIRECT override bound to '{direct_iface}'",
        level=Level.NOTE)
    return "\n".join(out) + ("\n" if content.endswith("\n") else "")


_GLOBAL_IFACE_RE = re.compile(r"^interface-name:\s*\S")
_PROVIDER_OVERRIDE_RE = re.compile(r"^ {4}override:\s*(#.*)?$")


def apply_mihomo_interface_binding(content: str, direct_iface: str, proxy_iface: str) -> str:
    """mihomo.yaml content with a top-level "interface-name" set to
    direct_iface -- the default for DIRECT and anything else with no more
    specific binding -- plus an "override: interface-name: <proxy_iface>"
    added to every proxy-providers entry, which applies it to every real
    proxy node that provider imports. mihomo has no per-node equivalent
    of sing-box's "direct" outbound / Surge's per-line policy to target
    more narrowly.

    An existing top-level "interface-name" line is overwritten in place
    rather than duplicated; an existing per-provider "override:" block
    (e.g. from a multi-subscription "additional-prefix") gets its own
    "interface-name" line appended rather than a second override block.
    """
    lines = content.splitlines()

    global_idx = next((i for i, line in enumerate(lines) if _GLOBAL_IFACE_RE.match(line)), None)
    if global_idx is not None:
        lines[global_idx] = f"interface-name: {direct_iface}"
    else:
        providers_idx = _find_key(lines, "proxy-providers")
        lines.insert(providers_idx if providers_idx is not None else 0,
                    f"interface-name: {direct_iface}")

    providers_idx = _find_key(lines, "proxy-providers")
    bound = 0
    if providers_idx is None:
        log("no 'proxy-providers:' key found -- proxy-interface binding not applied",
            level=Level.WARNING)
    else:
        block_end = _block_end(lines, providers_idx)
        starts = [i for i in range(providers_idx + 1, block_end) if _KEY_RE.match(lines[i])]
        ranges = list(zip(starts, starts[1:] + [block_end]))
        for entry_start, entry_end in reversed(ranges):  # reverse: keep earlier indices valid
            override_idx = next((j for j in range(entry_start + 1, entry_end)
                                 if _PROVIDER_OVERRIDE_RE.match(lines[j])), None)
            if override_idx is not None:
                lines.insert(override_idx + 1, f"      interface-name: {proxy_iface}")
            else:
                lines[entry_end:entry_end] = ["    override:", f"      interface-name: {proxy_iface}"]
            bound += 1

    log(f"interface-binding: bound {bound} proxy-provider(s) in mihomo.yaml to "
        f"'{proxy_iface}', set top-level interface-name to '{direct_iface}'",
        level=Level.NOTE)
    return "\n".join(lines) + ("\n" if content.endswith("\n") else "")


