"""The three kinds of rule a rules.toml group is split into, and how each kind
is named, ordered and supported per client.

Every rules.toml block's merged rules are divided by what they match on,
and each kind becomes its own rule-set, named `<slug>_<kind>`:

    process   process_name, process_path,              `<slug>_process`
              process_path_regex
    domain    domain, domain_suffix, domain_keyword     `<slug>_domain`
    ip        ip_cidr                                   `<slug>_ip`

A kind with no rules in the block produces no rule-set, so a block yields
between one and three of them. Each rule-set is written once per client
format that can represent it:

    surge     surge/<tag>.conf     process, domain, ip
    singbox   singbox/<tag>.srs    process, domain, ip
    mihomo    mihomo/<tag>.mrs     domain, ip
              mihomo/<tag>.yaml    process
                                   (mrs has only the `domain` and `ipcidr`
                                   behaviors -- no process rules, and no
                                   domain_keyword inside a domain rule-set;
                                   process rules go out as a classical-
                                   behavior .yaml rule-provider instead,
                                   the one mihomo format that can carry
                                   a process rule)

plus the platform-neutral canonical document `source/<tag>.json`.

A compressed file (.srs, .mrs) never stands alone: the file it was made from
stays beside it under the same name -- `singbox/<tag>.json`, the document
sing-box compiled, and `mihomo/<tag>.yaml`, the payload mihomo converted (a
mihomo process rule-set is the .yaml itself and has no .mrs). The
repository's task refuses to publish a tree where one is missing
(github.missing_twins).

A client may not be able to express every field of a kind: Surge has no
regular-expression process rule, so `process_path_regex` is left out of
`surge/<tag>.conf` (and noted in the log), and `process_path` is written as
`PROCESS-NAME,<full path>`, Surge's full-path mode. sing-box and mihomo carry
all three process fields.

RULE_TYPES is also the order rule-sets are emitted in wherever they are
listed together -- the aggregate route configs -- across all blocks:
every block's process rule-set first, then every domain one, then every ip
one. Cheapest test first: a process name is already known locally, a domain
comes from already-sniffed SNI/Host, and an ip_cidr match against a fake-ip
destination generally forces an on-demand DNS resolution, so it runs only
after everything cheaper has failed.
"""
from __future__ import annotations

from typing import NamedTuple

from ..platforms import MIHOMO, SINGBOX, SURGE

PROCESS = "process"
DOMAIN = "domain"
IP = "ip"

# Canonical order: the emission order in every aggregate.
RULE_TYPES: tuple[str, ...] = (PROCESS, DOMAIN, IP)

# The sing-box rule fields (fetch_cache.MERGE_FIELDS) each kind carries.
# Together they must cover MERGE_FIELDS exactly -- build.py checks this at
# import, since a field in none of them would be dropped without a trace.
TYPE_FIELDS: dict[str, tuple[str, ...]] = {
    PROCESS: ("process_name", "process_path", "process_path_regex"),
    DOMAIN: ("domain", "domain_suffix", "domain_keyword"),
    IP: ("ip_cidr",),
}

# Kinds whose fields are alternatives, so each field is written as a rule
# object of its own. sing-box ANDs the fields of one rule object (a process
# whose name AND path AND path regex all match), while the objects of a
# rule-set are ORed; the domain fields need no split because sing-box ORs
# domain, domain_suffix and domain_keyword itself.
ONE_RULE_PER_FIELD: frozenset[str] = frozenset({PROCESS})

# Which kinds each client format has a rule-set file for. mihomo covers all
# three: domain/ip as compiled .mrs, process as a classical-behavior .yaml
# rule-provider (see write_outputs() in build.py) -- mrs has no process
# behavior.
PLATFORM_RULE_TYPES: dict[str, tuple[str, ...]] = {
    SURGE: RULE_TYPES,
    SINGBOX: RULE_TYPES,
    MIHOMO: RULE_TYPES,
}

# Layout revision of the published rule-set tree (names, formats, suffixes,
# the fields each rule-set carries, and the file kept beside each compressed
# one). Folded into rules.sha256, so a snapshot published under another
# layout never passes for the current one -- see route_output.rules_digest().
# Bump it when the layout, or what a build keeps of the rules, changes.
RULES_LAYOUT_VERSION = 5


class RuleSet(NamedTuple):
    """One rule-set a block wrote: its kind and its tag (`<slug>_<kind>`)."""
    rule_type: str
    tag: str


def rule_set_tag(slug: str, rule_type: str) -> str:
    """The tag / file stem of `slug`'s rule-set of kind `rule_type`."""
    return f"{slug}_{rule_type}"