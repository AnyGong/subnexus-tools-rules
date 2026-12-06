"""Optional, slower checks: what still resolves if a subscription's nodes
for one region disappear.

A region-scoped pattern (`{"source": "proxy", "regex": "HK|TW|JP"}`) or a
region selector referenced by a group can go from "has members" to "has
none" on any given day, purely because the subscription's mix of nodes
shifted -- no rules.toml or settings.json edit involved. groups.py already
skips such a group with a WARNING rather than emit an empty one (see its
module docstring), which turns it into exactly the same "referenced but
undefined" situation refs.py already explains -- just one no config edit
caused, and none will fix. So these are reported as warnings, each tagged
with the region whose absence would trigger it, not errors: they describe
a risk in the current design, not a mistake in the current files.

`python3 -m proxy_tools.cli check --resilience` runs one synthetic build per region (sing-box
only -- the platform every reference class in refs.py applies to) with
that region's nodes left out, and reports the newly-undefined policy
groups next to the outbound survival check.
"""
from __future__ import annotations

from pathlib import Path

from ..platforms import SINGBOX
from ..proxy.groups_config import load_special_groups, resolve_outbound_display_names
from ..proxy.region_groups import load_regions
from .findings import WARNING, Finding
from .inputs import Inputs
from .refs import analyse, declared_groups, explain
from .synth import synthetic_node_names, write_proxy_half


def check_region_loss(inp: Inputs, work: Path, *, rules_dir: Path, block_results: list,
                      baseline_undefined: set[str]) -> list[Finding]:
    """One Finding per (region, policy group) where removing that region's
    synthetic nodes makes `find_undefined()` newly report the group on
    sing-box -- i.e. beyond whatever `baseline_undefined` already flagged
    with the region present, so a region that's already broken for other
    reasons isn't reported twice."""
    regions = load_regions(inp.regions)
    special = load_special_groups(inp.settings)
    declared = declared_groups(special)
    outbound_names = resolve_outbound_display_names(special)
    findings: list[Finding] = []

    for code in sorted(regions):
        names, _unreachable = synthetic_node_names(regions, exclude=frozenset({code}))
        if not names:
            continue          # only one region defined at all -- nothing to compare against
        proxy_dir = work / f"resilience-{code}" / "proxy"
        write_proxy_half(inp, names, proxy_dir)
        undefined, users = analyse(SINGBOX, inp, proxy_dir=proxy_dir, rules_dir=rules_dir,
                                   block_results=block_results, outbound_names=outbound_names)
        if undefined is None:
            continue           # a template problem; the main run already reports it
        newly = sorted(set(undefined.names) - baseline_undefined)
        for name in newly:
            finding = explain(name, [SINGBOX], inp=inp, declared=declared,
                              rule_groups=[(b, SINGBOX) for b in users.get(name, [])],
                              build_logs=[])
            finding.code, finding.severity = "W401", WARNING
            finding.title = (f"policy group '{name}' would become undefined on singbox if region "
                             f"'{code}' had no matching nodes")
            finding.details.insert(0, f"only reproduces with region '{code}''s nodes entirely "
                                      f"absent from the subscription -- not the case right now")
            findings.append(finding)
    return findings
