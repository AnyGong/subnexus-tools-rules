"""The hand-edited files a preflight run reads, gathered in one place.

Everything defaults to the project's real files (paths.py). A caller that
wants to check another tree -- the tests build throw-away copies with a
deliberate mistake in them -- passes `Inputs.from_root(<dir>)`.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from ..paths import ROOT_DIR
from ..platforms import MIHOMO, SINGBOX, SURGE


@dataclass(frozen=True)
class Inputs:
    root: Path
    settings: Path
    regions: Path
    rules: Path
    surge_template: Path
    singbox_template: Path
    mihomo_template: Path

    @classmethod
    def from_root(cls, root: Path = ROOT_DIR) -> "Inputs":
        root = Path(root)
        return cls(root=root,
                   settings=root / "config" / "settings.json",
                   regions=root / "config" / "regions.json",
                   rules=root / "rules" / "rules.toml",
                   surge_template=root / "templates" / "surge.conf",
                   singbox_template=root / "templates" / "singbox.json",
                   mihomo_template=root / "templates" / "mihomo.yaml")

    def template(self, platform: str) -> Path:
        return {SURGE: self.surge_template, SINGBOX: self.singbox_template,
                MIHOMO: self.mihomo_template}[platform]

    def rel(self, path: Path) -> str:
        """`path` as shown in a message: relative to the root when it is
        under it."""
        try:
            return str(Path(path).resolve().relative_to(self.root.resolve()))
        except ValueError:
            return str(path)
