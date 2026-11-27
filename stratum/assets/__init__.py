"""Packaged default assets (`packs/`, `prompts/`, `skills/`) resolved via `importlib.resources`."""
from __future__ import annotations

from importlib import resources
from pathlib import Path


def resolve_asset_dir(subpath: str) -> Path:
    """Return a concrete filesystem `Path` to a packaged subdirectory under `stratum/assets`."""
    ref = resources.files("stratum.assets").joinpath(subpath)
    direct = Path(str(ref))
    if direct.is_dir():
        return direct.resolve()
    return (Path(__file__).resolve().parent / subpath).resolve()


ASSETS_ROOT: Path = Path(__file__).resolve().parent
PACKS_DIR: Path = resolve_asset_dir("packs")
PROMPTS_DIR: Path = resolve_asset_dir("prompts")
SKILLS_DIR: Path = resolve_asset_dir("skills")

__all__ = [
    "ASSETS_ROOT",
    "PACKS_DIR",
    "PROMPTS_DIR",
    "SKILLS_DIR",
    "resolve_asset_dir",
]
