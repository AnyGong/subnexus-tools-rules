"""What one run of the app's rules stage (`StageContext`) or of the repository's task (`RunContext`) was asked to do,
resolved once from the parsed arguments, plus the shared notification helper."""
from __future__ import annotations

import argparse
from dataclasses import dataclass
from pathlib import Path

from ..console import Outcome, notify_macos
from ..paths import CACHE_DIR, RULES_FILE, RULES_OUT_DIR, SETTINGS_CONFIG

# Where the sing-box / mihomo executables are installed, under the project root. Never the root itself: the repository
# publishes a `mihomo/` folder of rule-sets at its top level, and a `mihomo` executable cannot share that name.
BIN_DIR_NAME = ".bin"


@dataclass(frozen=True)
class StageContext:
    """The paths and platforms of the rules stage the app runs: sync the rules, wait for the build, pull it."""
    args: argparse.Namespace
    platforms: tuple[str, ...]
    project_root: Path
    rules_file: Path
    rules_dir: Path
    settings_path: Path

    @classmethod
    def from_args(cls, args: argparse.Namespace, platforms: tuple[str, ...]) -> "StageContext":
        return cls(args=args, platforms=platforms, project_root=args.project_root.resolve(),
                   rules_file=args.rules_file or RULES_FILE, rules_dir=args.rules_dir or RULES_OUT_DIR,
                   settings_path=args.settings_path or SETTINGS_CONFIG)

    def notify(self, outcome: Outcome, title: str, message: str, **kwargs) -> None:
        """notify_macos(), but only when the run was started with --notify
        (a stage never posts unless cli.py asked it to)."""
        if getattr(self.args, "notify", False):
            notify_macos(outcome, title, message, **kwargs)


@dataclass(frozen=True)
class RunContext(StageContext):
    """The task's context: the stage's, plus where it caches, finds its compilers and mirrors its sources."""
    cache_dir: Path
    bin_dir: Path
    remote_dir: Path | None
    tmp_dir: Path

    @classmethod
    def from_args(cls, args: argparse.Namespace, platforms: tuple[str, ...]) -> "RunContext":
        base = StageContext.from_args(args, platforms)
        return cls(args=base.args, platforms=base.platforms, project_root=base.project_root,
                   rules_file=base.rules_file, rules_dir=base.rules_dir, settings_path=base.settings_path,
                   cache_dir=args.cache_dir or CACHE_DIR,
                   bin_dir=(args.bin_dir or (base.project_root / BIN_DIR_NAME)).resolve(),
                   remote_dir=None if args.no_remote_mirror else (args.remote_dir or (base.rules_dir / "remote")),
                   tmp_dir=base.rules_dir / ".tmp")
