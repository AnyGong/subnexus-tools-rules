"""The authoritative check: the real `proxy_tools.assemble.main()`, run on
the synthetic build (synth.py), one platform at a time.

Everything else in this package -- lint.py's static checks, refs.py's
"who referenced this / why isn't it defined" attribution -- exists to
make a failure here readable. This module is what decides pass/fail: it
calls production code and nothing else, so a check the assemble stage
grows later (assemble/verify.py, assemble/verify_refs.py, or a brand new
one wired into the assemble stage) is picked up automatically, with no edit
needed here. Findings this module can't enrich with a rules.toml/template
location still get reported -- as the exact message
dist/build_failure.txt would carry -- rather than silently passing.
"""
from __future__ import annotations

import re
from pathlib import Path

from ..console import Level
from .findings import ERROR, Finding
from .inputs import Inputs
from .refs import Declared, declared_groups, explain
from .synth import run_assemble

# Matches the assemble stage's own "references undefined outbound(s): a, b" /
# "references undefined policy(ies): a, b" wording (singbox / surge).
_UNDEFINED_LIST_RE = re.compile(
    r"references undefined (?:outbound\(s\)|polic(?:y|ies)\(ies\)|policy\(ies\)): ([^\n]+?) --")
# Matches verify_mihomo_config()'s per-policy message, repeated for each
# undefined name in the "; "-joined mihomo.yaml failure.
_MIHOMO_UNDEFINED_RE = re.compile(r"rule policy '([^']+)' is not a defined")


def _extract_undefined_names(message: str) -> list[str]:
    names: list[str] = []
    match = _UNDEFINED_LIST_RE.search(message)
    if match:
        names.extend(n.strip() for n in match.group(1).split(",") if n.strip())
    names.extend(_MIHOMO_UNDEFINED_RE.findall(message))
    return names


def _generic_finding(platform: str, message: str) -> Finding:
    """A FATAL the assemble stage raised that doesn't match a name-list pattern
    this module knows how to enrich -- reported verbatim so it's never
    silently dropped, tagged with whichever code its wording matches."""
    code = "E104"
    if "more than once" in message:
        code = "E105"
    elif "empty outbound" in message or "empty polic" in message:
        code = "E102"
    elif "dangling reference" in message:
        code = "E107"
    return Finding(code, ERROR, f"{platform}: assemble rejected this build", [],
                   [message if len(message) <= 500 else message[:497] + "..."],
                   ["this is the exact message dist/build_failure.txt would contain for this "
                    "platform"])


def run_gate(inp: Inputs, work: Path, platforms: tuple[str, ...], *, proxy_dir: Path,
            rules_dir: Path, block_results: list, outbound_names: dict[str, str],
            declared: list[Declared] | None = None) -> tuple[list[Finding], set[str]]:
    """(findings, the set of platform-qualified undefined names seen) for
    every platform in `platforms`, by actually running assemble.main()
    against the synthetic build and translating any FATAL it logged."""
    from .refs import analyse   # local import: avoids a cycle at module load

    declared = declared_groups({}) if declared is None else declared
    findings: list[Finding] = []
    seen_undefined: set[str] = set()

    for platform in platforms:
        result = run_assemble(inp, work, platform, proxy_dir=proxy_dir, rules_dir=rules_dir)
        if result.ok:
            continue
        # assemble.main() logs exactly one "assemble aborted -- <reason>" FATAL
        # per failing platform (see assemble/pipeline.py's _VerificationFailed handler);
        # everything else FATAL-level in the run is a verifier's own per-item
        # log call that <reason> already summarizes, so using only the
        # "aborted" line(s) avoids reporting the same problem twice.
        aborted = [msg for level, msg in result.logs
                  if level == Level.FATAL and msg.startswith("assemble aborted -- ")]
        fatal_messages = aborted or [msg for level, msg in result.logs if level == Level.FATAL] \
                         or ([result.failure] if result.failure else
                             [f"assemble failed for {platform} but logged nothing -- see the run "
                              f"directly with `python3 -m proxy_tools.assemble --platform {platform}`"])
        # find_undefined()/aggregate_policy_refs() give the readable "who
        # referenced this" -- ask for it once per platform, reuse for
        # every FATAL line that names one of the same policies.
        undefined, users = analyse(platform, inp, proxy_dir=proxy_dir, rules_dir=rules_dir,
                                   block_results=block_results, outbound_names=outbound_names)
        known_names = set(undefined.names) if undefined else set()

        for message in fatal_messages:
            names = [n for n in _extract_undefined_names(message) if n in known_names]
            if names:
                for name in names:
                    if (platform, name) in seen_undefined:
                        continue
                    seen_undefined.add((platform, name))
                    findings.append(explain(name, [platform], inp=inp, declared=declared,
                                            rule_groups=[(b, platform) for b in users.get(name, [])],
                                            build_logs=[]))
            else:
                findings.append(_generic_finding(platform, message))

    return findings, {f"{p}:{n}" for p, n in seen_undefined}
