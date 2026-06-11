"""Write the report to the GitHub Actions Step Summary (or stdout when run locally)."""

from __future__ import annotations

import os


def write(markdown: str) -> None:
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as f:
            f.write(markdown + "\n")
    else:
        print(markdown)
