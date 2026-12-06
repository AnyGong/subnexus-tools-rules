"""What a preflight check reports: a Finding, and how a list of them is
printed.

A finding has a stable `code`, a severity, a one-line title, the places in
the hand-edited inputs it points at (`file:line` so a terminal or editor can
jump there), the reasoning that led to it, and -- where one exists -- the
concrete edit that fixes it. Errors are what would make the assemble stage
fail (or ship a config that fails on first use); warnings are things that
are legal today but likely to break later.
"""
from __future__ import annotations

from dataclasses import dataclass, field

ERROR = "error"
WARNING = "warning"


@dataclass
class Finding:
    code: str
    severity: str
    title: str
    where: list[str] = field(default_factory=list)
    details: list[str] = field(default_factory=list)
    fix: list[str] = field(default_factory=list)

    @property
    def is_error(self) -> bool:
        return self.severity == ERROR

    def render(self) -> str:
        mark = "✗" if self.is_error else "!"
        lines = [f"{mark} {self.code} {self.title}"]
        for label, items in (("at", self.where), ("why", self.details), ("fix", self.fix)):
            for i, item in enumerate(items):
                # The label only on the first line of its group; the rest
                # are continuation lines (a JSON snippet stays copyable).
                prefix = f"    {label:<4} " if i == 0 else "         "
                lines.append(prefix + item)
        return "\n".join(lines)


def sort_key(finding: Finding) -> tuple[int, str, str]:
    return (0 if finding.is_error else 1, finding.code, finding.title)


def summarize(findings: list[Finding]) -> str:
    errors = sum(1 for f in findings if f.is_error)
    warnings = len(findings) - errors
    return f"{errors} error(s), {warnings} warning(s)"
