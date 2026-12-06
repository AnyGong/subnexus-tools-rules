"""The client formats this project builds, and how a run is narrowed to some
of them.

    surge     dist/surge.conf     rule files: surge/<tag>.conf
    singbox   dist/singbox.json   rule files: singbox/<tag>.srs   (needs the sing-box binary)
    mihomo    dist/mihomo.yaml    rule files: mihomo/<tag>.mrs    (needs the mihomo binary)

where <tag> is `<block>_process`, `<block>_domain` or `<block>_ip` -- see
rules/rule_types.py for which kinds each platform has a file for.

A run builds every platform unless it names a subset with `--platform`.
Each stage that produces per-platform output accepts the option -- the rules
stage, the proxy stage and the assemble stage -- and `proxy_tools.cli` accepts it in
front of any command, forwarding it to every stage that takes it:

    python3 -m proxy_tools.cli --platform surge
    python3 -m proxy_tools.cli --platform surge,singbox
    python3 -m proxy_tools.cli proxy --platform mihomo
    python3 -m proxy_tools.assemble --platform singbox

The value is a comma-separated list and the option may be repeated;
`all` (or leaving the option out) selects every platform. The result is always
a tuple of canonical names in PLATFORMS order, however the run spelled it.

The subscription fetch produces no per-platform output and takes no
`--platform`.
"""
from __future__ import annotations

import argparse
from typing import Iterable, Sequence

SURGE = "surge"
SINGBOX = "singbox"
MIHOMO = "mihomo"

# Canonical order. Also the order a stage processes platforms in.
PLATFORMS: tuple[str, ...] = (SURGE, SINGBOX, MIHOMO)

PLATFORM_OPTION = "--platform"

_ALIASES = {"sing-box": SINGBOX}
_ALL = "all"


class PlatformError(ValueError):
    """A --platform value that names no known platform."""


def parse_platforms(values: Iterable[str] | None) -> tuple[str, ...]:
    """Resolve raw --platform values into canonical platform names.

    `values` is every occurrence of the option, each possibly a
    comma-separated list. None or empty selects every platform, as does
    the word `all` appearing anywhere in the list. Names are
    case-insensitive; duplicates collapse. Raises PlatformError for a name
    that isn't a platform or for an empty selection such as `--platform ,`.
    """
    tokens: list[str] = []
    for value in values or ():
        tokens.extend(part.strip().lower() for part in str(value).split(","))
    tokens = [token for token in tokens if token]

    if not tokens:
        if values:
            raise PlatformError(f"empty {PLATFORM_OPTION} value -- expected one or more of: "
                                f"{', '.join(PLATFORMS)} (or '{_ALL}')")
        return PLATFORMS

    selected: set[str] = set()
    for token in tokens:
        if token == _ALL:
            return PLATFORMS
        name = _ALIASES.get(token, token)
        if name not in PLATFORMS:
            raise PlatformError(f"unknown platform '{token}' -- expected one or more of: "
                                f"{', '.join(PLATFORMS)} (or '{_ALL}')")
        selected.add(name)
    return tuple(p for p in PLATFORMS if p in selected)


def add_platform_argument(parser: argparse.ArgumentParser) -> None:
    """Add `--platform` to a stage's own parser. Read the result back with
    resolve_platforms()."""
    parser.add_argument(
        PLATFORM_OPTION, action="append", default=None, metavar="NAME[,NAME...]",
        help=f"build only these client formats: {', '.join(PLATFORMS)}, a comma-separated "
             f"list of them, or '{_ALL}'. Repeatable. Default: all.")


def resolve_platforms(parser: argparse.ArgumentParser, args: argparse.Namespace) -> tuple[str, ...]:
    """The platforms a stage's parsed `--platform` selects; exits through
    parser.error() (status 2, usage line) on an unknown name."""
    try:
        return parse_platforms(args.platform)
    except PlatformError as exc:
        parser.error(str(exc))
        raise  # parser.error() never returns; keeps type checkers honest


def extract_platform_values(argv: Sequence[str]) -> tuple[list[str], list[str]]:
    """Split every `--platform X` / `--platform=X` occurrence out of `argv`.

    Returns (values, rest): the raw option values in the order given, and
    the remaining arguments in their original order. A trailing
    `--platform` with no value contributes an empty value, which
    parse_platforms() rejects."""
    values: list[str] = []
    rest: list[str] = []
    args = list(argv)
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == PLATFORM_OPTION:
            values.append(args[i + 1] if i + 1 < len(args) else "")
            i += 2
            continue
        if arg.startswith(PLATFORM_OPTION + "="):
            values.append(arg[len(PLATFORM_OPTION) + 1:])
            i += 1
            continue
        rest.append(arg)
        i += 1
    return values, rest


def platform_argv(platforms: Sequence[str]) -> list[str]:
    """The argv fragment that makes a stage build exactly `platforms`.
    Empty for the full set, so a full-platform run forwards nothing."""
    if tuple(platforms) == PLATFORMS:
        return []
    return [PLATFORM_OPTION, ",".join(platforms)]


def describe(platforms: Sequence[str]) -> str:
    """Human-readable selection for log lines: 'all platforms (...)' or 'surge, singbox'."""
    if tuple(platforms) == PLATFORMS:
        return f"all platforms ({', '.join(PLATFORMS)})"
    return ", ".join(platforms)
