"""Structured, colorized console logging plus a macOS notification helper.

Every stage logs through this module, so output stays consistent whether a
stage runs standalone or under the `cli.py` dispatcher.

    from ..console import log, phase, Level, Phase, Outcome, notify_macos

    log("starting up", level=Level.STEP)
    with phase(Phase.FETCH, label="FETCH (3 subscriptions)"):
        log("fetching...", level=Level.INFO)

Phases mark *what kind* of work is happening, independent of severity, so
a WARNING logged mid-merge and a WARNING logged mid-write are visually
distinguishable at a glance: INIT (config/setup), FETCH (network/cache),
MERGE (combining fetched data into one result), WRITE (writing output
files), PUBLISH (git-based tag resolution/pull/push, distinct from an
ordinary rule-source FETCH), ROLLBACK (restoring a last-known-good
snapshot after a failure), HEALTH (subscription health checks), NOTIFY
(OS-level notifications). Pick the one matching the work actually being
done, not the module it happens to live in.

Environment variables:
  LOG_LEVEL       DEBUG|INFO|STEP|SUCCESS|NOTE|WARNING|ERROR|FATAL (default
                  INFO). STEP/NOTE share INFO's severity tier.
  LOG_COLOR_MODE  "dark" or "light" palette. Defaults to dark.
  NO_COLOR        if set, disables ANSI color entirely.
  FORCE_COLOR     if set, enables ANSI color even when stderr isn't a TTY.
  GITHUB_ACTIONS  set by GitHub Actions; also enables color.
  LOG_STYLE       "compact" for a host that shows the lines in a pane of its
                  own (the app's output pane): one mark in a two-column
                  gutter instead of the emoji and level word, no function
                  name, no phase on a line inside its phase, no phase
                  banner, and no color. Anything else keeps the format above.
"""
from __future__ import annotations

import os
import sys
import threading
from contextlib import contextmanager
from enum import Enum
from typing import NamedTuple

# ===========================================================================
# Logging
# ===========================================================================


class Level(Enum):
    DEBUG = ("DEBUG", "🔍", (120, 130, 145), (110, 118, 130))
    INFO = ("INFO", "ℹ️ ", (96, 178, 255), (10, 90, 190))
    STEP = ("STEP", "🚀", (186, 140, 255), (110, 55, 200))
    SUCCESS = ("SUCCESS", "✅", (88, 214, 141), (20, 130, 65))
    NOTE = ("NOTE", "📝", (154, 205, 255), (40, 100, 165))
    WARNING = ("WARNING", "⚠️ ", (255, 196, 61), (165, 105, 0))
    ERROR = ("ERROR", "❌", (255, 99, 99), (185, 30, 30))
    FATAL = ("FATAL", "💥", (255, 92, 158), (170, 0, 85))

    def __init__(self, label, emoji, dark_rgb, light_rgb):
        self.label = label
        self.emoji = emoji
        self.dark_rgb = dark_rgb
        self.light_rgb = light_rgb


class Phase(Enum):
    INIT = ("INIT", "🧭", (150, 150, 255), (75, 75, 205))
    FETCH = ("FETCH", "📥", (102, 187, 255), (10, 105, 195))
    MERGE = ("MERGE", "🔀", (255, 173, 102), (170, 90, 10))
    HEALTH = ("HEALTH", "🩺", (255, 141, 179), (185, 35, 90))
    PUBLISH = ("PUBLISH", "📤", (129, 236, 236), (0, 130, 130))
    ROLLBACK = ("ROLLBACK", "⏪", (255, 140, 140), (190, 40, 40))
    NOTIFY = ("NOTIFY", "🔔", (255, 214, 128), (170, 110, 0))
    WRITE = ("WRITE", "💾", (140, 202, 255), (15, 110, 190))

    def __init__(self, label, emoji, dark_rgb, light_rgb):
        self.label = label
        self.emoji = emoji
        self.dark_rgb = dark_rgb
        self.light_rgb = light_rgb


class Outcome(Enum):
    SUCCESS = ("✅", "Glass")
    FAILURE = ("❌", "Basso")
    TERMINATED = ("🛑", "Sosumi")

    def __init__(self, emoji, sound):
        self.emoji = emoji
        self.sound = sound


def _detect_dark_mode():
    override = os.environ.get("LOG_COLOR_MODE", "").strip().lower()
    if override in ("dark", "light"):
        return override == "dark"
    return True


def _color_enabled():
    if os.environ.get("NO_COLOR") is not None:
        return False
    if os.environ.get("FORCE_COLOR") is not None or os.environ.get("GITHUB_ACTIONS") is not None:
        return True
    try:
        return sys.stderr.isatty()
    except Exception:
        return False


_DARK_MODE = _detect_dark_mode()
_COLOR_ENABLED = _color_enabled()
_RESET = "\x1b[0m"
_DIM = "\x1b[2m"
_BOLD = "\x1b[1m"


def _rgb(rgb):
    r, g, b = rgb
    return f"\x1b[38;2;{r};{g};{b}m"


_LEVEL_SEVERITY = {
    Level.DEBUG: 0,
    Level.INFO: 10, Level.NOTE: 10, Level.STEP: 10,
    Level.SUCCESS: 20,
    Level.WARNING: 30,
    Level.ERROR: 40,
    Level.FATAL: 50,
}


def _resolve_min_level():
    name = os.environ.get("LOG_LEVEL", "INFO").strip().upper()
    try:
        return Level[name]
    except KeyError:
        return Level.INFO


_MIN_LEVEL = _resolve_min_level()
_CURRENT_PHASE = None
_LOG_LOCK = threading.Lock()


_CAPTURE: list[tuple[Level, str]] | None = None


@contextmanager
def capture_logs():
    """Collect every log() call made inside the `with` block as
    (Level, message) pairs -- yielded as a list that fills as they happen
    -- regardless of LOG_LEVEL. Nothing is printed while capturing, so a
    caller that runs production code only to inspect its diagnostics (the
    preflight dry-run) decides what to show. Nested blocks: the innermost
    one collects."""
    global _CAPTURE
    previous, records = _CAPTURE, []
    _CAPTURE = records
    try:
        yield records
    finally:
        _CAPTURE = previous


def _compact():
    return os.environ.get("LOG_STYLE", "").strip().lower() == "compact"


# The compact style's gutter: two columns, a mark for what matters and blanks for the rest, so the text of every line
# starts in the same column and a mark stands out at a glance. The marks are the ones a host's pane colours.
_COMPACT_MARKS = {
    Level.DEBUG: "· ",
    Level.INFO: "  ", Level.NOTE: "  ", Level.STEP: "  ",
    Level.SUCCESS: "✓ ",
    Level.WARNING: "⚠ ",
    Level.ERROR: "✗ ", Level.FATAL: "✗ ",
}


def _compact_line(msg, level, phase, indent):
    """One line in the compact style. A warning or an error names its phase (it says where the trouble is); every other
    line is inside its phase's stretch and does not. A message of several lines keeps the gutter on each."""
    body = str(msg).replace("\n", "\n" + "  " + "  " * indent)
    where = f"[{phase.label}] " if phase is not None and _LEVEL_SEVERITY[level] >= _LEVEL_SEVERITY[Level.WARNING] else ""
    return f"{_COMPACT_MARKS[level]}{'  ' * indent}{where}{body}\n"


def log(msg, *, level=Level.INFO, phase=None, func=None, indent=0):
    if _CAPTURE is not None:
        _CAPTURE.append((level, str(msg)))
        return
    if _LEVEL_SEVERITY[level] < _LEVEL_SEVERITY[_MIN_LEVEL]:
        return

    active_phase = phase if phase is not None else _CURRENT_PHASE
    if _compact():
        with _LOG_LOCK:
            sys.stderr.write(_compact_line(msg, level, active_phase, indent))
        return
    if func is None:
        try:
            func = sys._getframe(1).f_code.co_name
        except Exception:
            func = "?"

    color = _rgb(level.dark_rgb if _DARK_MODE else level.light_rgb) if _COLOR_ENABLED else ""
    reset = _RESET if _COLOR_ENABLED else ""
    dim = _DIM if _COLOR_ENABLED else ""
    bold = _BOLD if _COLOR_ENABLED else ""

    level_tag = f"{bold}{level.label:<7}{reset}{color}" if _COLOR_ENABLED else f"{level.label:<7}"
    context_bits = []
    if active_phase is not None:
        context_bits.append(f"{active_phase.emoji}{active_phase.label}")
    if func and func not in ("<module>", "?"):
        context_bits.append(func)
    context = f"{dim}[{' · '.join(context_bits)}]{reset} " if context_bits else ""
    indent_str = "    " * indent

    line = f"{indent_str}{color}{level.emoji} {level_tag}{reset} {context}{msg}\n"
    with _LOG_LOCK:
        sys.stderr.write(line)


class _PhaseCtx:
    def __init__(self, p, label=None, banner=True):
        self.p = p
        self.label = label or p.label
        self.banner = banner
        self._summary_parts: list[str] = []

    def summarize(self, text: str) -> None:
        """Register one short fragment (e.g. "12 node(s) written") to
        include in this phase's "done" line, logged when the `with`
        block exits without raising. Call any number of times within
        the block; fragments are joined with '; ' in the order
        registered, so a stage's summary can be built up incrementally
        across its own logical segments rather than composed all at
        once at the end. Has no effect if the block raises -- no
        summary is logged on a failed phase, matching the plain
        "done" banner's own behavior."""
        self._summary_parts.append(text)

    def __enter__(self):
        global _CURRENT_PHASE
        self._prev = _CURRENT_PHASE
        _CURRENT_PHASE = self.p
        # The compact style has no banner: the host marks where a stage begins, and the done line says which phase ended.
        if self.banner and not _compact():
            log(f"{'─' * 3} {self.label} {'─' * max(3, 36 - len(self.label))}",
                level=Level.STEP, phase=self.p, func="")
        return self

    def __exit__(self, exc_type, exc, tb):
        global _CURRENT_PHASE
        if exc is None and self.banner:
            summary = f" -- {'; '.join(self._summary_parts)}" if self._summary_parts else ""
            log(f"{self.label} done{summary}", level=Level.SUCCESS, phase=self.p, func="")
        _CURRENT_PHASE = self._prev
        return False


def phase(p, label=None, banner=True):
    return _PhaseCtx(p, label, banner)


# ===========================================================================
# macOS notifications
# ===========================================================================

# Flip to False to silence notifications everywhere.
NOTIFY_ON_MACOS = True


class Notification(NamedTuple):
    outcome: Outcome
    title: str
    message: str
    subtitle: str | None = None
    sound: str | None = None


_HELD: list[Notification] | None = None


def notifications_enabled():
    return NOTIFY_ON_MACOS and sys.platform == "darwin"


def hold_notifications():
    """Collect notify_macos() calls instead of posting them, so a caller
    that owns the whole run can post a single notification when it ends."""
    global _HELD
    _HELD = []


def release_notifications():
    """Stop holding and return everything collected since hold_notifications()."""
    global _HELD
    held, _HELD = _HELD or [], None
    return held


def notify_macos(outcome, title, message, subtitle=None, sound=None):
    """Post a best-effort macOS notification titled '<outcome emoji> <title>'.
    `message` is the body under the title; for Outcome.TERMINATED it carries
    the reason the run was stopped. Failures are logged and swallowed -- a
    broken notification must never fail a build."""
    note = Notification(outcome, title, message, subtitle, sound)
    if _HELD is not None:
        _HELD.append(note)
    else:
        _post(note)


def _post(note):
    if not notifications_enabled():
        return

    def _esc(s):
        # A raw newline would terminate the AppleScript statement.
        return (str(s)
                .replace("\\", "\\\\")
                .replace('"', '\\"')
                .replace("\r", " ")
                .replace("\n", " "))

    title = f"{note.outcome.emoji} {note.title}"
    parts = [f'display notification "{_esc(note.message)}" with title "{_esc(title)}"']
    if note.subtitle:
        parts.append(f'subtitle "{_esc(note.subtitle)}"')
    parts.append(f'sound name "{_esc(note.sound or note.outcome.sound)}"')
    script = " ".join(parts)
    try:
        import subprocess
        subprocess.run(["osascript", "-e", script], check=False, capture_output=True, timeout=5)
    except Exception as e:
        log(f"macOS notification failed (non-fatal): {e}",
            level=Level.WARNING, phase=Phase.NOTIFY)
