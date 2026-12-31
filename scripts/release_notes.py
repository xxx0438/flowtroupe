# Copyright (C) 2027 MachineryAEO.
# SPDX-License-Identifier: AGPL-3.0-only

"""Extract one version's section from CHANGELOG.md for GitHub release notes.

Usage: python scripts/release_notes.py 0.4.2 --tag v0.4.2 --out release-notes.md
"""

from __future__ import annotations

import argparse
import re
from pathlib import Path


def extract_section(changelog: str, version: str) -> str:
    pattern = re.compile(
        r"^## \[?" + re.escape(version) + r"\]?[^\n]*\n(.*?)(?=^## |\Z)",
        re.M | re.S,
    )
    match = pattern.search(changelog)
    return match.group(1).strip() if match else ""


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version", help="Package version without the leading 'v'.")
    parser.add_argument("--tag", default=None, help="Git tag, used for the changelog link.")
    parser.add_argument("--changelog", default="CHANGELOG.md")
    parser.add_argument("--out", default="release-notes.md")
    args = parser.parse_args()

    text = Path(args.changelog).read_text(encoding="utf-8")
    notes = extract_section(text, args.version)
    if not notes:
        notes = f"See CHANGELOG.md for the changes in {args.version}."
    tag = args.tag or f"v{args.version}"
    notes += (
        "\n\nFull changelog: "
        f"https://github.com/xxx0438/flowtroupe/blob/{tag}/CHANGELOG.md\n"
    )
    Path(args.out).write_text(notes, encoding="utf-8")


if __name__ == "__main__":
    main()
