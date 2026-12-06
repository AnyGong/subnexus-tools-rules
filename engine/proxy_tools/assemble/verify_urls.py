"""The URL gate: every rule-set URL a client config ships is well formed for the run's CDN base and names a file the
rules repository published. The repository's task runs it before it pushes, and the assemble stage runs it against what
the rules stage pulled.

It checks correctness and existence, not live reachability: that depends on the network when a client fetches the URL
(the rules stage's reachability check has already warned about the CDN). It runs only when the rules stage left a
publish record (rules/github.py), over the content of each merged config before it is written.
"""
from __future__ import annotations

import re
from typing import Any, Iterable

_RULE_SET = re.compile(r"^\s*RULE-SET\s*,\s*(\S+?)\s*,", re.IGNORECASE)
_PROVIDER_URL = re.compile(r"\burl:\s*(https?://[^\s,}]+)")
_RULE_PROVIDERS = re.compile(r"^rule-providers:\s*(#.*)?$")


def singbox_urls(doc: dict[str, Any]) -> list[str]:
    route = doc.get("route")
    rule_sets = route.get("rule_set") if isinstance(route, dict) else None
    return [rs["url"] for rs in rule_sets or [] if isinstance(rs, dict) and isinstance(rs.get("url"), str)]


def surge_urls(text: str) -> list[str]:
    """The URL-shaped targets of RULE-SET lines; a built-in target such as SYSTEM or LAN is not a URL."""
    urls = []
    for line in text.splitlines():
        match = _RULE_SET.match(line)
        if match and match.group(1).lower().startswith(("http://", "https://")):
            urls.append(match.group(1))
    return urls


def mihomo_urls(text: str) -> list[str]:
    """The `url:` of every entry of the top-level rule-providers block."""
    urls, inside = [], False
    for line in text.splitlines():
        if _RULE_PROVIDERS.match(line):
            inside = True
            continue
        if line.strip() and not line[0].isspace() and not line.startswith("#"):
            inside = False
        if inside:
            match = _PROVIDER_URL.search(line)
            if match:
                urls.append(match.group(1))
    return urls


def check_urls(urls: Iterable[str], cdn_base: str, published: Iterable[str]) -> list[str]:
    """One `<url> -- <reason>` per distinct URL that is malformed for `cdn_base` or names an unpublished file."""
    prefix = cdn_base.rstrip("/") + "/"
    files = set(published)
    problems = []
    for url in sorted(set(urls)):
        reason = _problem(url, prefix, files)
        if reason:
            problems.append(f"{url} -- {reason}")
    return problems


def _problem(url: str, prefix: str, published: set[str]) -> str | None:
    if not url.startswith(prefix):
        return f"does not start with this run's expected base {prefix!r}"
    rel = url[len(prefix):]
    parts = rel.split("/")
    # .srs -> singbox/, .conf -> surge/, .mrs and .yaml -> mihomo/ (process rule-sets are classical YAML, domain and
    # IP rule-sets are compiled MRS files).
    subdir = ("singbox" if rel.endswith(".srs") else "surge" if rel.endswith(".conf")
              else "mihomo" if rel.endswith((".mrs", ".yaml")) else None)
    if subdir is None:
        return f"unexpected file extension for a rule-set URL: {rel!r}"
    if len(parts) != 2 or parts[0] != subdir:
        return f"path after the base is not '{subdir}/<filename>': {rel!r}"
    if rel not in published:
        return f"no file at {rel!r} was published to the rules repository this run"
    return None


def failure_message(config: str, problems: list[str]) -> str:
    return (f"{config} references rule-set URL(s) that are malformed or unpublished: " + "; ".join(problems)
            + " -- a client config with such a path is never shipped. (This checks that the path is correctly "
              "formed and the file was published, not live reachability.)")
