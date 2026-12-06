"""The unified entry point.

    python3 -m proxy_tools.cli                      full pipeline, in order:
                                           subscribe -> proxy -> rules -> assemble
    python3 -m proxy_tools.cli [args...]            full pipeline, with [args...]
                                           forwarded to the rules stage only
    python3 -m proxy_tools.cli subscribe [args...]   the subscription fetch only
    python3 -m proxy_tools.cli proxy     [args...]   the proxy stage only
    python3 -m proxy_tools.cli rules     [args...]   the rules stage only
    python3 -m proxy_tools.cli check     [args...]   offline preflight check (no network, no
                                           generated/ or dist/ writes); `check -h` for its own
                                           flags. Not part of the no-argument
                                           pipeline below -- run it separately.

    python3 -m proxy_tools.cli --platform surge [...]         build one client format only
    python3 -m proxy_tools.cli --platform surge,singbox [...] or a subset of them

Anything after `rules`, `subscribe` or `proxy` is forwarded verbatim to that
stage's own argument parser -- `rules -h` lists what each accepts.

Flags given directly, with no subcommand name in front (e.g.
`python3 -m proxy_tools.cli --timeout 60`), run the full pipeline
and forward those flags to the `rules` stage -- `subscribe`, `proxy`, and
`assemble` always run with their own defaults. `assemble` always reads from
`generated/rules`, the unified output directory. Recognized by the first
argument starting with `-`; anything else is treated as an unknown subcommand.

Platform selection
------------------
`--platform NAME[,NAME...]` (surge, singbox, mihomo, or `all`; see
platforms.py) is the one option this entry point interprets itself. It may appear
anywhere on the command line. It is validated before any stage runs, then
forwarded to every stage that produces per-platform output -- rules, proxy
and assemble -- in the full pipeline and in the single-stage commands
alike. `subscribe` produces none and never receives it. Left out, every
platform is built and no stage is handed the option.

There is no `assemble` subcommand: the final merge runs as the last stage
of the no-argument pipeline, or directly via
`python3 -m proxy_tools.assemble` when you need its own flags.

Notifications
-------------
On macOS every run posts exactly one notification, when the whole run ends --
never at the end of an intermediate stage. Its title starts with an emoji:
✅ success, ❌ failure, 🛑 terminated; for 🛑 the body under the title is the
reason the run was stopped (Ctrl-C, SIGTERM/SIGHUP, or a stage that refused to
start, such as a rules stage that cannot find a token). `--no-notify` silences it;
`--notify` is still accepted and changes nothing. Both are interpreted here,
wherever they appear on the command line, and never reach a stage as such.

Embedding: set_stage_listener() reports each stage's start/end, run_stage() runs one stage by name.

Every stage is imported and called in-process rather than spawned as a
subprocess, so all of them log through the shared console module and no
stage has to round-trip through a file just to hand off to the next.

Pipeline mode
-------------
Stages run in order and stop at the first one that fails. Each runs with
its own defaults; per-stage flags can only be forwarded when that stage is
invoked individually (the rules stage's flags, and the platform selection,
are the exceptions -- see above).

The order is the cheapest and likeliest to fail first, so a problem costs the least: `subscribe` (a fetch), `proxy`
(conversion), `rules` (by far the slowest) and `assemble` last.

Note that `subscribe` and `proxy` overlap: `proxy` does its own fetch
internally, since it needs the in-memory proxy list rather than just a warm
cache. `subscribe` surfaces fetch failures first. A subscription fetched live
by `subscribe` is not fetched again by `proxy` in the same run and still counts
as live there (subscriptions/fetch.py).

In the full pipeline `proxy` is also given --verify-references: it checks what
it wrote against what rules.toml and the templates refer to (preflight/check.py,
verify_proxy_output()), so a policy group this subscription cannot supply stops
the run before `rules` starts rather than at `assemble`.
"""
from __future__ import annotations

import signal
import sys
import time

from .console import (Level, Notification, Outcome, hold_notifications, log,
                      notifications_enabled, notify_macos, release_notifications)
from .platforms import (PlatformError, describe, extract_platform_values, parse_platforms,
                        platform_argv)

COMMANDS = ("subscribe", "proxy", "rules", "check")

# Stages that produce per-platform output, and so receive --platform.
# `subscribe` produces none.
_PLATFORM_STAGES = ("rules", "proxy", "assemble", "check")

NOTIFY_OPTION = "--notify"
NO_NOTIFY_OPTION = "--no-notify"

# Stages that report their own outcome through notify_macos() when given --notify.
_NOTIFY_STAGES = ("rules", "proxy", "assemble")

_active_stage: str | None = None

# A host that embeds the pipeline (the app) registers a listener to learn when each stage starts and
# ends without parsing log text: fn(name, state, seconds) with state "start", "ok" or "fail". No-op when unset.
_stage_listener = None


def set_stage_listener(fn) -> None:
    """Register (or, with None, clear) the stage listener. A listener that raises is ignored."""
    global _stage_listener
    _stage_listener = fn


def _notify_stage(name: str, state: str, seconds: float) -> None:
    if _stage_listener is None:
        return
    try:
        _stage_listener(name, state, seconds)
    except Exception:
        pass


class _Terminated(BaseException):
    def __init__(self, signal_name, code):
        super().__init__(signal_name)
        self.signal_name = signal_name
        self.code = code


def _call_stage(fn, argv: list[str]) -> int:
    """Call a stage's main(argv), normalizing a plain int return and a
    sys.exit()-raised SystemExit into a single exit code."""
    try:
        code = fn(argv)
    except SystemExit as exc:
        code = exc.code
    if code is None:
        return 0
    if not isinstance(code, int):
        return 1
    return code


def _run_rules(argv: list[str]) -> int:
    from .rules import pipeline
    return _call_stage(pipeline.main, argv)


def _run_subscribe(argv: list[str]) -> int:
    from .subscriptions import fetch
    return _call_stage(fetch.main, argv)


def _run_proxy(argv: list[str]) -> int:
    from .proxy import pipeline
    return _call_stage(pipeline.main, argv)


def _run_assemble(argv: list[str]) -> int:
    from . import assemble
    return _call_stage(assemble.main, argv)


def _run_check(argv: list[str]) -> int:
    from .preflight import check
    return _call_stage(check.main, argv)


_DISPATCH = {
    "subscribe": _run_subscribe,
    "proxy": _run_proxy,
    "rules": _run_rules,
    "check": _run_check,
}


def _run_stage(name: str, fn, argv: list[str]) -> int:
    global _active_stage
    _active_stage = name
    _notify_stage(name, "start", 0.0)
    started = time.monotonic()
    try:
        code = fn(argv)
    except BaseException:
        _notify_stage(name, "fail", time.monotonic() - started)
        raise
    _notify_stage(name, "fail" if code else "ok", time.monotonic() - started)
    return code


# Every stage by name, for a host that runs an arbitrary subset (`assemble` has no command-line subcommand).
STAGES = {
    "check": _run_check,
    "subscribe": _run_subscribe,
    "proxy": _run_proxy,
    "rules": _run_rules,
    "assemble": _run_assemble,
}


def run_stage(name: str, argv: list[str]) -> int:
    """Run one stage in-process through the same path as the dispatcher (listener included)."""
    return _run_stage(name, STAGES[name], argv)


def run_pipeline(rules_argv: list[str] | None = None,
                 platforms: tuple[str, ...] | None = None,
                 notify: bool = False) -> int:
    """Default mode: subscribe -> proxy -> rules -> assemble, stopping at
    the first stage that fails. rules_argv, if given, is forwarded to the
    rules stage's own parser -- subscribe, proxy, and assemble always run
    with their own defaults. `platforms`, if it names fewer than every
    platform, is forwarded to the rules, proxy and assemble stages. `notify`
    makes the rules, proxy and assemble stages report to notify_macos()."""
    rules_argv = rules_argv or []
    platform_args = platform_argv(platforms) if platforms else []
    notify_args = [NOTIFY_OPTION] if notify else []
    log(f"parameters: rules stage args={rules_argv or '(none)'}, "
        f"platforms={describe(platforms) if platforms else 'all'}",
        level=Level.NOTE)
    stages = [
        ("subscribe", _run_subscribe, []),
        ("proxy", _run_proxy, ["--verify-references"] + platform_args + notify_args),
        ("rules", _run_rules, rules_argv + platform_args + notify_args),
        ("assemble", _run_assemble, platform_args + notify_args),
    ]
    log(f"running full pipeline: {' -> '.join(name for name, _, _ in stages)}"
        + (f" (rules args: {' '.join(rules_argv)})" if rules_argv else "")
        + (f" (platforms: {', '.join(platforms)})" if platform_args else ""),
        level=Level.STEP)

    for name, fn, args in stages:
        log(f"--- stage: {name} ---", level=Level.STEP)
        code = _run_stage(name, fn, args)
        if code:
            log(f"pipeline stopped -- '{name}' stage failed (exit code {code})",
                level=Level.FATAL)
            return code
        log(f"stage '{name}' finished", level=Level.SUCCESS)

    log("pipeline finished -- every stage succeeded", level=Level.SUCCESS)
    return 0


def _run(argv: list[str], notify: bool) -> int:
    platform_values, argv = extract_platform_values(argv)
    try:
        platforms = parse_platforms(platform_values)
    except PlatformError as exc:
        log(str(exc), level=Level.FATAL)
        return 2
    platform_args = platform_argv(platforms)

    if not argv:
        return run_pipeline(platforms=platforms, notify=notify)

    command, rest = argv[0], argv[1:]
    if command in ("-h", "--help"):
        print(__doc__)
        return 0
    if command not in _DISPATCH:
        if command.startswith("-"):
            # No subcommand named -- these are flags for the full pipeline,
            # forwarded to the rules stage (see run_pipeline()).
            log(f"no subcommand given -- '{command}' starts with '-', so treating "
                f"the full argument list as flags for the full pipeline's rules "
                f"stage: {' '.join(argv)}", level=Level.NOTE)
            return run_pipeline(argv, platforms=platforms, notify=notify)
        log(f"unknown command '{command}' -- expected one of: {', '.join(COMMANDS)} "
            f"(or no argument at all to run the full pipeline)", level=Level.FATAL)
        return 2

    if command in _PLATFORM_STAGES:
        rest = rest + platform_args
    elif platform_args:
        log(f"'{command}' produces no per-platform output -- ignoring "
            f"--platform {','.join(platforms)}", level=Level.WARNING)
    if notify and command in _NOTIFY_STAGES:
        rest = rest + [NOTIFY_OPTION]

    log(f"dispatching to stage '{command}' with args: {' '.join(rest) if rest else '(none)'}",
        level=Level.NOTE)
    return _run_stage(command, _DISPATCH[command], rest)


def _install_termination_handlers() -> None:
    def handler(signum, _frame):
        raise _Terminated(signal.Signals(signum).name, 128 + signum)

    for name in ("SIGTERM", "SIGHUP"):
        sig = getattr(signal, name, None)
        if sig is not None:
            try:
                signal.signal(sig, handler)
            except ValueError:
                return


def _success_note(label: str, held: list[Notification]) -> Notification:
    if not held:
        detail = "every stage succeeded" if label == "pipeline" else f"'{label}' stage completed"
        return Notification(Outcome.SUCCESS, f"{label} finished", detail)
    subtitles = list(dict.fromkeys(n.subtitle for n in held if n.subtitle))
    return held[-1]._replace(subtitle="; ".join(subtitles) or None)


def _failure_note(label: str, code: int, held: list[Notification]) -> Notification:
    for note in reversed(held):
        if note.outcome is not Outcome.SUCCESS:
            return note
    where = f"'{_active_stage}' stage failed" if _active_stage else "run failed"
    return Notification(Outcome.FAILURE, f"{label} failed",
                        f"{where} (exit code {code}) -- see the logs")


def _report_outcome(label: str, code: int) -> None:
    held = release_notifications()
    note = _success_note(label, held) if code == 0 else _failure_note(label, code, held)
    notify_macos(note.outcome, note.title, note.message, note.subtitle, note.sound)


def _report_termination(label: str, reason: str, code: int) -> int:
    release_notifications()
    where = f" during the '{_active_stage}' stage" if _active_stage else ""
    log(f"terminated -- {reason}{where}", level=Level.WARNING)
    notify_macos(Outcome.TERMINATED, f"{label} terminated", f"{reason}{where}")
    return code


def main() -> int:
    argv = sys.argv[1:]
    log(f"proxy_tools.cli invoked with: {' '.join(argv) if argv else '(no arguments -- full pipeline, stage defaults)'}",
        level=Level.NOTE)

    wants_notify = NO_NOTIFY_OPTION not in argv
    argv = [arg for arg in argv if arg not in (NOTIFY_OPTION, NO_NOTIFY_OPTION)]
    if not (wants_notify and notifications_enabled()) or {"-h", "--help"} & set(argv):
        return _run(argv, notify=False)

    label = argv[0] if argv and argv[0] in _DISPATCH else "pipeline"
    hold_notifications()
    _install_termination_handlers()
    try:
        code = _run(argv, notify=True)
    except KeyboardInterrupt:
        return _report_termination(label, "Interrupted by user (Ctrl-C)", 130)
    except _Terminated as exc:
        return _report_termination(label, f"Received {exc.signal_name}", exc.code)
    except Exception as exc:
        release_notifications()
        notify_macos(Outcome.FAILURE, f"{label} crashed", f"{type(exc).__name__}: {exc}")
        raise
    _report_outcome(label, code)
    return code


if __name__ == "__main__":
    sys.exit(main())