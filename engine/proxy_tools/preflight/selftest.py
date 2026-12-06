"""`python3 -m proxy_tools.preflight.selftest` -- regression checks for
this package itself, run against disposable copies of the real project
tree with one deliberate mistake each.

No pytest dependency: the engine has no test framework, so
these are plain assertions with a pass/fail summary, in the same
dependency-free spirit as the rest of `proxy_tools`. Exit code 0 iff every
case behaved as expected.

Each case copies the whole project tree (minus `generated/`, `dist/`,
`.git`, caches -- small and fast, ~1-2 MB) into a temp directory, applies
one mutation, and asserts on the Finding codes `check.run()` returns.
Keeping this against real copies of the actual files, rather than
hand-built fixtures, is deliberate: a fixture can drift from what the
real templates/rules.toml look like, and quietly stop exercising the
code path it was written for.
"""
from __future__ import annotations

import shutil
import sys
import tempfile
import traceback
from contextlib import contextmanager
from pathlib import Path
from typing import Callable, Iterator

from ..paths import ROOT_DIR
from .check import run
from .inputs import Inputs
from .synth import ALL_PLATFORMS

_SKIP_DIRS = {"generated", "dist", ".git", "__pycache__", ".cache", "node_modules"}


@contextmanager
def _project_copy(root: Path = ROOT_DIR) -> Iterator[Path]:
    with tempfile.TemporaryDirectory(prefix="preflight-selftest-") as tmp:
        dest = Path(tmp) / "project"
        shutil.copytree(root, dest, ignore=shutil.ignore_patterns(*_SKIP_DIRS))
        yield dest


def _codes(findings) -> set[str]:
    return {f.code for f in findings}


def _replace_once(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    if old not in text:
        raise AssertionError(f"fixture out of date: {old!r} not found in {path}")
    if text.count(old) != 1:
        raise AssertionError(f"fixture ambiguous: {old!r} appears {text.count(old)} times in {path}")
    path.write_text(text.replace(old, new, 1), encoding="utf-8")


Case = tuple[str, Callable[[Inputs], None], set[str]]


def _case_healthy(_inp: Inputs) -> None:
    pass


def _case_undefined_outbound(inp: Inputs) -> None:
    _replace_once(inp.rules, 'name = "youtube"\nproxy = "媒体社交"\n',
                 'name = "youtube"\nproxy = "TotallyUndefinedGroup"\n')


def _case_typo_outbound(inp: Inputs) -> None:
    _replace_once(inp.rules, 'name = "youtube"\nproxy = "媒体社交"\n',
                 'name = "youtube"\nproxy = "媒体社交s"\n')


def _case_blank_outbound(inp: Inputs) -> None:
    _replace_once(
        inp.rules,
        'name = "youtube"\nproxy = "媒体社交"\nno-resolve-ip = true\n',
        'name = "youtube"\nno-resolve-ip = true\n')


def _case_bridge_excluded(inp: Inputs) -> None:
    _replace_once(inp.settings, '"国际抖音": {', '"国际抖音": {\n      "bridge": ["surge"],')


def _case_dangling_detour(inp: Inputs) -> None:
    """Adds a `detour` sing-box's own `check`/`run` won't reject at
    start-up (see assemble/verify_refs.py) to a real DNS server entry --
    a JSON-level edit, since no template server carries one to string-
    replace."""
    import json
    doc = json.loads(inp.singbox_template.read_text(encoding="utf-8"))
    servers = doc["dns"]["servers"]
    target = next(s for s in servers if s.get("tag") == "aliyun-dns-2")
    target["detour"] = "no-such-outbound-xyz"
    inp.singbox_template.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n",
                                    encoding="utf-8")


# (label, mutation, expected finding codes -- a superset check: every code
# listed must appear; extra codes from the same run are fine)
CASES: list[Case] = [
    ("healthy repo", _case_healthy, set()),
    ("undefined outbound in rules.toml", _case_undefined_outbound, {"E101"}),
    ("typo'd outbound (did-you-mean)", _case_typo_outbound, {"E101"}),
    ("group missing its proxy = key", _case_blank_outbound, {"E102"}),
    ("group excluded via bridge but still referenced", _case_bridge_excluded, {"E101"}),
    ("dangling sing-box detour reference", _case_dangling_detour, {"E107"}),
]


def _run_case(label: str, mutate: Callable[[Inputs], None], expected: set[str]) -> str | None:
    """None on pass, else a failure description."""
    with _project_copy() as project:
        inp = Inputs.from_root(project)
        try:
            mutate(inp)
        except AssertionError as exc:
            return f"fixture setup failed: {exc}"
        try:
            findings, _elapsed = run(inp, ALL_PLATFORMS, resilience=False)
        except Exception:
            return "run() raised:\n" + traceback.format_exc()
        got = _codes(findings)
        missing = expected - got
        if missing:
            rendered = "\n".join(f.render() for f in findings) or "(no findings)"
            return f"expected code(s) {sorted(missing)} not found; got {sorted(got)}\n{rendered}"
        if not expected and got:
            rendered = "\n".join(f.render() for f in findings)
            return f"expected a clean run but got {sorted(got)}\n{rendered}"
        return None


def main() -> int:
    failures = 0
    for label, mutate, expected in CASES:
        failure = _run_case(label, mutate, expected)
        if failure is None:
            print(f"  ok  {label}")
        else:
            failures += 1
            print(f"FAIL  {label}")
            for line in failure.splitlines():
                print(f"      {line}")
    print(f"\n{len(CASES) - failures}/{len(CASES)} case(s) passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
