#!/usr/bin/env python3
"""Relative-link checker for the repo's Markdown.

Verifies that every relative Markdown link target exists on disk. Ignores external
(http/https/mailto) links and pure in-page anchors (#...). Run from repo root:

    python .github/scripts/check_links.py
"""
import pathlib
import re
import sys

LINK = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
ROOT = pathlib.Path(__file__).resolve().parents[2]


def is_external(target: str) -> bool:
    return target.startswith(("http://", "https://", "mailto:", "#"))


def main() -> int:
    md_files = sorted(ROOT.rglob("*.md"))
    md_files = [f for f in md_files if ".git" not in f.parts]
    errors = []
    checked = 0

    for md in md_files:
        text = md.read_text(encoding="utf-8")
        for target in LINK.findall(text):
            target = target.strip()
            if is_external(target):
                continue
            # strip anchor and query
            path_part = target.split("#", 1)[0].split("?", 1)[0]
            if not path_part:
                continue
            checked += 1
            resolved = (md.parent / path_part).resolve()
            if not resolved.exists():
                errors.append(f"{md.relative_to(ROOT)} -> {target} (missing)")

    if errors:
        print("LINK CHECK FAILED:")
        for e in errors:
            print("  -", e)
        return 1
    print(f"link check OK: {checked} relative link(s) across {len(md_files)} file(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
