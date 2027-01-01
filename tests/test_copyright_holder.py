# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Copyright notices must name Yizhi Liu and must not name the former holder."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKIP_DIR_NAMES = {".git", ".venv", "venv", "dist", "build", "__pycache__", ".pytest_cache"}
FORMER_HOLDER = "MachineryAEO"


def _iter_text_files() -> list[Path]:
    files: list[Path] = []
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        if any(part in SKIP_DIR_NAMES for part in path.parts):
            continue
        files.append(path)
    return files


def test_no_copyright_line_names_former_holder() -> None:
    offenders: list[str] = []
    needle = FORMER_HOLDER.lower()
    for path in _iter_text_files():
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            lowered = line.lower()
            if "copyright" in lowered and needle in lowered:
                offenders.append(f"{path.relative_to(ROOT)}:{lineno}:{line}")
    assert offenders == []
