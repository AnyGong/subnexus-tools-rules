"""A synthetic build of everything the network stages would produce, and
the real assemble stage run over it.

The assemble stage merges two generated halves into the templates: the
proxy pipeline's output (policy groups built from the subscription's
nodes) and the rules pipeline's output (aggregate route configs plus the
per-rule-set files). Both halves need the network -- subscriptions, rule
sources -- and a published rules snapshot, which is why a mistake in
rules.toml or special_groups would otherwise surface only in a full run.

Everything that decides whether a *policy-group reference* resolves is,
however, independent of the actual node list and rule contents:

  proxy half   the real write_singbox / write_surge / write_mihomo, fed one
               made-up node per region in regions.json (so every
               `source: proxy` pattern that can match anything does),
  rules half   the real write_route_configs, fed one made-up rule-set of
               each kind per rules.toml block, plus an empty placeholder
               for every file a template's `{group_<file>}` could name,
  assemble     the real proxy_tools.assemble.main, unchanged.

No emission or verification logic is duplicated here, so this cannot drift
from what a real run does: whatever assemble would reject, this run rejects, with
the same messages. What it cannot see is data-dependent -- a subscription
that lost all its nodes of one region, a rule-set a block ends up not
having; resilience.py covers the first, and the second only matters for a
template that names a `{group_<file>}` by hand.

Nothing here touches the network (PROXY_TOOLS_OFFLINE) or the project's
generated/ and dist/ directories: everything goes to a temp directory.
"""
from __future__ import annotations

import os
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

from .. import assemble
from ..assemble.build import GROUP_EXT_SUBDIRS
from ..console import Level, capture_logs
from ..platforms import PLATFORMS
from ..proxy import mihomo as mihomo_output
from ..proxy import outputs
from ..proxy.groups_config import load_special_groups, resolve_outbound_display_names
from ..proxy.naming import load_invalid_proxy_node_patterns, tag_with_subscription
from ..proxy.region_groups import load_region_group, load_regions, region_for_name
from ..rules.publish import OFFLINE_ENV
from ..rules.route_output import write_route_configs
from ..rules.rule_types import RULE_TYPES, RuleSet, rule_set_tag
from ..rules.rules_file import RuleGroup, slugify_filename
from .inputs import Inputs

SYNTHETIC_CDN_BASE = "https://preflight.invalid/rules@v0"
SYNTHETIC_SUBSCRIPTION = "preflight"
_LATEST_UPDATE = "2000-01-01 00:00:00"


@contextmanager
def offline() -> Iterator[None]:
    """PROXY_TOOLS_OFFLINE set for the duration -- see
    rules.publish.resolve_latest_tag()."""
    previous = os.environ.get(OFFLINE_ENV)
    os.environ[OFFLINE_ENV] = "1"
    try:
        yield
    finally:
        if previous is None:
            os.environ.pop(OFFLINE_ENV, None)
        else:
            os.environ[OFFLINE_ENV] = previous


# --- Nodes -------------------------------------------------------------------

def synthetic_node_names(regions: dict[str, dict[str, Any]], *,
                         only: set[str] | None = None,
                         exclude: frozenset[str] = frozenset()) -> tuple[list[str], list[str]]:
    """([node name], [region codes no candidate name reaches]): one node
    name per region of `regions` that region_for_name() classifies as that
    region -- the name, the emoji, or the bare code, whichever the region's
    own regex accepts first. `only` / `exclude` narrow which regions get a
    node. An unreachable code means a regions.json regex that an earlier
    region always shadows, or one needing a name shape not tried here."""
    names: list[str] = []
    unreachable: list[str] = []
    for code, region in regions.items():
        if (only is not None and code not in only) or code in exclude:
            continue
        candidates = (f"{region.get('emoji', '')}{region.get('name', '')} 01",
                      f"{region.get('name', '')} 01", f"{code} 01",
                      f"{region.get('emoji', '')} {code} 01")
        for candidate in candidates:
            if candidate.strip() and region_for_name(candidate, regions) == code:
                names.append(candidate)
                break
        else:
            unreachable.append(code)
    return names, unreachable


def _proxies(names: list[str]) -> list[dict[str, Any]]:
    return tag_with_subscription(
        [{"name": n, "type": "ss", "server": "192.0.2.1", "port": 8388,
          "cipher": "aes-256-gcm", "password": "preflight"} for n in names],
        SYNTHETIC_SUBSCRIPTION)


# --- The two generated halves -------------------------------------------------

def write_proxy_half(inp: Inputs, node_names: list[str], out_dir: Path) -> None:
    """generated/proxy/{singbox.json,surge.conf,mihomo.yaml} for
    `node_names`, written by the real proxy-stage writers into `out_dir`."""
    out_dir.mkdir(parents=True, exist_ok=True)
    regions = load_regions(inp.regions)
    invalid = load_invalid_proxy_node_patterns(inp.settings)
    special = load_special_groups(inp.settings)
    region_group = load_region_group(inp.settings)
    proxies = _proxies(node_names)
    with capture_logs(), offline():
        singbox_names = outputs.write_singbox(
            proxies, regions, invalid, special, out_dir / "singbox.json",
            latest_update=_LATEST_UPDATE, region_group=region_group)
        outputs.write_surge(
            proxies, regions, invalid, special, out_dir / "surge.conf",
            latest_update=_LATEST_UPDATE, region_group=region_group)
        mihomo_output.write_mihomo(
            singbox_names, [{"name": SYNTHETIC_SUBSCRIPTION, "url": "https://preflight.invalid/sub"}],
            regions, special, out_dir / "mihomo.yaml", latest_update=_LATEST_UPDATE,
            invalid_proxy_node_config=invalid)


def write_rules_half(inp: Inputs, blocks: list[RuleGroup], rules_dir: Path,
                     platforms: tuple[str, ...]) -> list[tuple[RuleGroup, list[RuleSet]]]:
    """generated/rules for `blocks`: every block gets a rule-set of each
    kind, an empty file stands in for each file a `{group_<file>}`
    placeholder could name, and the aggregate route configs are written by
    the real write_route_configs(). Returns the (block, rule sets) list
    that call took, which is what maps an aggregate entry back to its
    rules.toml group."""
    block_results = [(b, [RuleSet(t, rule_set_tag(slugify_filename(b.name), t)) for t in RULE_TYPES])
                     for b in blocks]
    for _block, rule_sets in block_results:
        for rs in rule_sets:
            for ext, subdir in GROUP_EXT_SUBDIRS.items():
                placeholder = rules_dir / subdir / f"{rs.tag}.{ext}"
                placeholder.parent.mkdir(parents=True, exist_ok=True)
                placeholder.write_bytes(b"")
    special = load_special_groups(inp.settings)
    with capture_logs(), offline():
        write_route_configs(block_results, rules_dir=rules_dir, cdn_base_url=SYNTHETIC_CDN_BASE,
                            platforms=platforms,
                            outbound_names=resolve_outbound_display_names(special))
    return block_results


# --- The real assemble stage ----------------------------------------------------

@dataclass
class GateResult:
    platform: str
    ok: bool
    failure: str = ""          # dist/build_failure.txt's text
    logs: list[tuple[Level, str]] = field(default_factory=list)


def run_assemble(inp: Inputs, work: Path, platform: str, *, proxy_dir: Path,
                 rules_dir: Path) -> GateResult:
    """proxy_tools.assemble.main() for one platform over the synthetic
    halves, into `work`/dist-<platform>. One platform per call, because
    the real run stops at its first failing platform and would hide the
    others' problems."""
    dist = work / f"dist-{platform}"
    subs = work / "subscriptions"
    subs.mkdir(parents=True, exist_ok=True)
    argv = ["--platform", platform, "--project-root", str(inp.root),
            "--proxy-dir", str(proxy_dir), "--rules-dir", str(rules_dir),
            "--dist-dir", str(dist), "--subs-dir", str(subs),
            "--settings-path", str(inp.settings),
            "--surge-template", str(inp.surge_template),
            "--singbox-template", str(inp.singbox_template),
            "--mihomo-template", str(inp.mihomo_template)]
    with capture_logs() as logs, offline():
        rc = assemble.main(argv)
    failure_file = dist / assemble.BUILD_FAILURE_FILENAME
    failure = failure_file.read_text(encoding="utf-8").strip() if failure_file.exists() else ""
    return GateResult(platform, rc == 0, failure, list(logs))


ALL_PLATFORMS = tuple(PLATFORMS)
