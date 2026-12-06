"""`python3 -m proxy_tools.cli check` -- everything the assemble stage would reject,
found offline, with no subscription fetch, no rules publish, and nothing
written outside a temp directory.

    python3 -m proxy_tools.cli check                     lint + synthetic build, all platforms
    python3 -m proxy_tools.cli check --platform singbox   one platform only
    python3 -m proxy_tools.cli check --resilience         also: what a region going empty would break
    python3 -m proxy_tools.cli check --quiet              errors only, exit code still meaningful

Exit code is 0 iff no error-level Finding was produced (warnings never
fail the run).
"""
from __future__ import annotations

import argparse
import sys
import tempfile
import time
import traceback
from pathlib import Path

from ..config_validate import collect_config_problems
from ..paths import ROOT_DIR
from ..platforms import add_platform_argument, describe, resolve_platforms
from ..proxy.groups_config import load_special_groups, resolve_outbound_display_names
from ..proxy.region_groups import load_regions
from ..rules.rules_file import parse_rules_file
from .findings import ERROR, Finding, sort_key, summarize
from .inputs import Inputs
from .gate import run_gate
from .lint import lint_special_groups, lint_rules
from .refs import declared_groups
from .synth import synthetic_node_names, write_proxy_half, write_rules_half


def _unreachable_region_findings(inp: Inputs, unreachable: list[str]) -> list[Finding]:
    if not unreachable:
        return []
    return [Finding(
        "W101", "warning",
        f"{len(unreachable)} region(s) in regions.json have no synthetic name preflight could "
        f"build for them: {', '.join(unreachable)}",
        [f"{inp.rel(inp.regions)}  region(s): {', '.join(unreachable)}"],
        ["their regex needs a node-name shape this check doesn't try (emoji/name/code + ' 01'), so "
         "any policy group that only reaches them through a 'source: proxy' pattern was not "
         "exercised by this run"],
        ["no action needed unless a check that should have caught something didn't -- then widen "
         "synth.synthetic_node_names()'s candidate shapes"])]


def run(inp: Inputs, platforms: tuple[str, ...], *, resilience: bool) -> tuple[list[Finding], float]:
    started = time.monotonic()
    findings: list[Finding] = []

    config_problems = collect_config_problems(settings_path=inp.settings, regions_path=inp.regions)
    for problem in config_problems:
        findings.append(Finding("E001", ERROR, "config_validate.py: " + problem))
    # config_validate already caught anything that would stop settings.json/
    # regions.json/rules.toml from parsing at all -- the rest assumes they do.
    if any(f.is_error for f in findings):
        return sorted(findings, key=sort_key), time.monotonic() - started

    regions = load_regions(inp.regions)
    blocks = parse_rules_file(inp.rules.read_text(encoding="utf-8"))
    special = load_special_groups(inp.settings)
    declared = declared_groups(special)
    outbound_names = resolve_outbound_display_names(special)
    known_group_names = ({d.display for d in declared}
                         | set(load_regions(inp.regions))
                         | {r["name"] for r in regions.values() if r.get("name")})

    findings += lint_rules(inp, blocks, platforms, declared)
    findings += lint_special_groups(inp, declared, special, list(regions), known_group_names)

    node_names, unreachable = synthetic_node_names(regions)
    findings += _unreachable_region_findings(inp, unreachable)

    with tempfile.TemporaryDirectory(prefix="proxy-tools-preflight-") as tmp:
        work = Path(tmp)
        proxy_dir = work / "proxy"
        rules_dir = work / "rules"
        write_proxy_half(inp, node_names, proxy_dir)
        block_results = write_rules_half(inp, blocks, rules_dir, platforms)

        gate_findings, baseline_undefined = run_gate(
            inp, work, platforms, proxy_dir=proxy_dir, rules_dir=rules_dir,
            block_results=block_results, outbound_names=outbound_names, declared=declared)
        findings += gate_findings

        if resilience:
            from ..platforms import SINGBOX
            from .resilience import check_region_loss
            prefix = f"{SINGBOX}:"
            singbox_baseline = {name[len(prefix):] for name in baseline_undefined
                                if name.startswith(prefix)}
            findings += check_region_loss(inp, work, rules_dir=rules_dir,
                                          block_results=block_results,
                                          baseline_undefined=singbox_baseline)

    return sorted(findings, key=sort_key), time.monotonic() - started


def verify_proxy_output(inp: Inputs, platforms: tuple[str, ...], proxy_dir: Path) -> list[Finding] | None:
    """The authoritative gate of `run`, over the proxy half a real run wrote (`proxy_dir`) instead of synthetic nodes:
    what the assemble stage would reject for this subscription's actual nodes, found before the rules stage starts.

    The rules half is still synthetic, built from rules.toml alone: which policy groups the aggregates name does not
    depend on what the rule sources hold. Nothing touches the network or the project's generated/ and dist/.

    Returns the error findings (none: the merge should pass), or None when the gate cannot run because rules.toml is
    missing or does not parse; `check` reports why."""
    if not inp.rules.is_file():
        return None
    try:
        blocks = parse_rules_file(inp.rules.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    special = load_special_groups(inp.settings)
    declared = declared_groups(special)
    with tempfile.TemporaryDirectory(prefix="proxy-tools-gate-") as tmp:
        work = Path(tmp)
        rules_dir = work / "rules"
        block_results = write_rules_half(inp, blocks, rules_dir, platforms)
        findings, _undefined = run_gate(
            inp, work, platforms, proxy_dir=proxy_dir, rules_dir=rules_dir, block_results=block_results,
            outbound_names=resolve_outbound_display_names(special), declared=declared)
    return sorted(findings, key=sort_key)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="proxy_tools.cli check",
        description="Offline check: would this rules.toml / settings.json / templates combination "
                    "build cleanly, without touching the network or generated/, dist/.")
    add_platform_argument(parser)
    parser.add_argument("--project-root", type=Path, default=ROOT_DIR)
    parser.add_argument("--resilience", action="store_true",
                        help="also check what a region going empty would break (slower: one "
                             "synthetic build per region)")
    parser.add_argument("--quiet", action="store_true", help="print errors only, skip warnings")
    args = parser.parse_args(argv)
    platforms = resolve_platforms(parser, args)   # exits via parser.error() on a bad name

    inp = Inputs.from_root(args.project_root.resolve())
    for path, label in ((inp.settings, "settings.json"), (inp.rules, "rules.toml"),
                        (inp.regions, "regions.json")):
        if not path.is_file():
            print(f"✗ {label} not found at {path}", file=sys.stderr)
            return 2

    print(f"checking {describe(platforms)} against {inp.rel(inp.rules)}, "
         f"{inp.rel(inp.settings)}, and the templates ...")
    try:
        findings, elapsed = run(inp, platforms, resilience=args.resilience)
    except Exception:
        print("✗ preflight crashed -- this is a bug in the check itself, not necessarily in your "
             "config; the underlying build may still be fine", file=sys.stderr)
        traceback.print_exc()
        return 3

    shown = [f for f in findings if f.is_error or not args.quiet]
    for finding in shown:
        print(finding.render())
        print()

    errors = [f for f in findings if f.is_error]
    print(f"{summarize(findings)} in {elapsed:.1f}s"
         + (f" ({len(findings) - len(shown)} warning(s) hidden by --quiet)"
            if len(shown) < len(findings) else ""))
    if errors:
        print("✗ the assemble stage would fail -- fix the error(s) above")
        return 1
    print("✓ clean -- the assemble stage should pass for this platform selection")
    return 0


if __name__ == "__main__":
    sys.exit(main())
