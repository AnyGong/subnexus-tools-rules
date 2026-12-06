"""Reference integrity of a merged sing-box config beyond outbound tags:
DNS-server tags, rule-set tags, http-client tags and `detour`s.

assemble/verify.py checks that every *outbound* a route rule or selector
names exists. sing-box has four more places where one part of the file
names another by tag, and neither `sing-box check` nor sing-box's start-up
looks at most of them:

    DNS server tag   dns.final, dns.rules[].server, route.rules[].server (the
                     `resolve` action), route.default_domain_resolver,
                     dns.servers[].domain_resolver / .address_resolver,
                     outbounds[].domain_resolver
    rule-set tag     route.rules[].rule_set, dns.rules[].rule_set
    http-client tag  route.default_http_client, route.rule_set[].http_client
    outbound tag     dns.servers[].detour, http_clients[].detour,
                     route.rule_set[].download_detour

A dangling one is accepted by `sing-box check` and by start-up, and only
surfaces as "DNS server not found: <tag>" (or the like) on the first
connection that reaches the rule -- so a shipped config can look healthy
and still fail for one class of traffic. Catching it here, once the
template and the generated halves are merged, is the only time the whole
picture is available.

Like the checks in assemble/verify.py this is fatal: each problem is
logged FATAL and returned, and the assemble stage aborts the platform.
"""
from __future__ import annotations

from typing import Any, Iterator

from ..console import log, Level

# sing-box's own built-in outbound kinds -- valid `detour` targets even
# when the template doesn't define them under exactly these tags. Kept
# identical to verify._SINGBOX_BUILTIN_OUTBOUNDS.
_BUILTIN_OUTBOUNDS = {"direct", "block", "dns-out"}


def _tags(items: Any) -> set[str]:
    return {i["tag"] for i in items
            if isinstance(i, dict) and isinstance(i.get("tag"), str) and i["tag"]} \
        if isinstance(items, list) else set()


def _as_list(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value] if value else []
    if isinstance(value, list):
        return [v for v in value if isinstance(v, str) and v]
    return []


def _resolver_tag(value: Any) -> str | None:
    """`domain_resolver` / `default_domain_resolver` is either a bare DNS
    server tag or an object whose `server` is one."""
    if isinstance(value, str):
        return value or None
    if isinstance(value, dict):
        server = value.get("server")
        return server if isinstance(server, str) and server else None
    return None


def _walk_rules(rules: Any, path: str) -> Iterator[tuple[str, dict[str, Any]]]:
    """Every rule dict under `rules`, descending into logical rules'
    own `rules` -- as (path, rule)."""
    if not isinstance(rules, list):
        return
    for i, rule in enumerate(rules):
        if not isinstance(rule, dict):
            continue
        here = f"{path}[{i}]"
        yield here, rule
        yield from _walk_rules(rule.get("rules"), f"{here}.rules")


def _describe_rule(rule: dict[str, Any]) -> str:
    matched = _as_list(rule.get("rule_set"))
    if matched:
        return f" (rule_set: {', '.join(matched)})"
    action = rule.get("action")
    return f" (action: {action})" if isinstance(action, str) else ""


def verify_singbox_references(doc: dict[str, Any]) -> list[str]:
    """Human-readable problems -- one per dangling DNS-server / rule-set /
    http-client / detour reference in `doc`, sorted, also logged FATAL --
    or [] when everything resolves."""
    dns = doc.get("dns") if isinstance(doc.get("dns"), dict) else {}
    route = doc.get("route") if isinstance(doc.get("route"), dict) else {}

    dns_servers = _tags(dns.get("servers"))
    rule_sets = _tags(route.get("rule_set"))
    http_clients = _tags(doc.get("http_clients"))
    outbound_tags = (_tags(doc.get("outbounds")) | _tags(doc.get("endpoints"))
                     | _BUILTIN_OUTBOUNDS)

    problems: list[str] = []

    def need(kind: str, known: set[str], name: str | None, where: str, container: str) -> None:
        if name and name not in known:
            problems.append(f"{where} references {kind} '{name}' that isn't defined in "
                            f"{container}")

    # --- DNS server tags -------------------------------------------------
    need("DNS server", dns_servers, dns.get("final") if isinstance(dns.get("final"), str) else None,
         "dns.final", "dns.servers")
    for where, rule in _walk_rules(dns.get("rules"), "dns.rules"):
        server = rule.get("server")
        need("DNS server", dns_servers, server if isinstance(server, str) else None,
             where + _describe_rule(rule), "dns.servers")
    for where, rule in _walk_rules(route.get("rules"), "route.rules"):
        server = rule.get("server")
        need("DNS server", dns_servers, server if isinstance(server, str) else None,
             where + _describe_rule(rule), "dns.servers")
    need("DNS server", dns_servers, _resolver_tag(route.get("default_domain_resolver")),
         "route.default_domain_resolver", "dns.servers")
    servers = dns.get("servers")
    for i, server in enumerate(servers if isinstance(servers, list) else []):
        if not isinstance(server, dict):
            continue
        label = f"dns.servers[{i}]" + (f" ('{server['tag']}')" if isinstance(server.get("tag"), str) else "")
        need("DNS server", dns_servers, _resolver_tag(server.get("domain_resolver")),
             f"{label}.domain_resolver", "dns.servers")
        need("DNS server", dns_servers, _resolver_tag(server.get("address_resolver")),
             f"{label}.address_resolver", "dns.servers")
        detour = server.get("detour")
        need("outbound", outbound_tags, detour if isinstance(detour, str) else None,
             f"{label}.detour", "outbounds")
    outbounds = doc.get("outbounds")
    for i, ob in enumerate(outbounds if isinstance(outbounds, list) else []):
        if isinstance(ob, dict):
            need("DNS server", dns_servers, _resolver_tag(ob.get("domain_resolver")),
                 f"outbounds[{i}] ('{ob.get('tag', '?')}').domain_resolver", "dns.servers")

    # --- rule-set tags ---------------------------------------------------
    for base, rules in (("dns.rules", dns.get("rules")), ("route.rules", route.get("rules"))):
        for where, rule in _walk_rules(rules, base):
            for name in _as_list(rule.get("rule_set")):
                need("rule-set", rule_sets, name, where, "route.rule_set")

    # --- http-client tags and download detours ---------------------------
    default_client = route.get("default_http_client")
    need("http client", http_clients,
         default_client if isinstance(default_client, str) else None,
         "route.default_http_client", "http_clients")
    for i, rs in enumerate(route.get("rule_set") if isinstance(route.get("rule_set"), list) else []):
        if not isinstance(rs, dict):
            continue
        label = f"route.rule_set[{i}] ('{rs.get('tag', '?')}')"
        client = rs.get("http_client")
        need("http client", http_clients, client if isinstance(client, str) else None,
             f"{label}.http_client", "http_clients")
        detour = rs.get("download_detour")
        need("outbound", outbound_tags, detour if isinstance(detour, str) else None,
             f"{label}.download_detour", "outbounds")
    for i, client in enumerate(doc.get("http_clients") if isinstance(doc.get("http_clients"), list) else []):
        if isinstance(client, dict):
            detour = client.get("detour")
            need("outbound", outbound_tags, detour if isinstance(detour, str) else None,
                 f"http_clients[{i}] ('{client.get('tag', '?')}').detour", "outbounds")

    problems = sorted(set(problems))
    for problem in problems:
        log(f"singbox.json: {problem} -- sing-box accepts this at `check` and at start-up and "
            f"only fails when a connection reaches it", level=Level.FATAL)
    return problems
