#!/usr/bin/env python3
"""Structural lint for Sigma rules in ot-cybersec.

Not a full pySigma validation — a dependency-light gate that checks each rule has
the fields this repo requires and that ids are unique. Run:

    python .github/scripts/sigma_lint.py detections/sigma
"""
import sys
import pathlib
import re

REQUIRED = ["title", "id", "status", "description", "logsource", "detection"]
# 'condition' must appear inside the detection block.


def find_yaml(root: pathlib.Path):
    yield from root.rglob("*.yml")
    yield from root.rglob("*.yaml")


def load_min(text: str) -> dict:
    """Minimal top-level key reader (avoids a PyYAML dependency).

    Good enough for structural presence checks: records top-level keys and whether
    'condition:' appears anywhere in the document.
    """
    keys = set()
    for line in text.splitlines():
        m = re.match(r"^([A-Za-z_][\w-]*):", line)
        if m:
            keys.add(m.group(1))
    return keys


def main(argv):
    root = pathlib.Path(argv[1] if len(argv) > 1 else "detections/sigma")
    files = sorted(find_yaml(root))
    if not files:
        print(f"no sigma files under {root}")
        return 1

    errors = []
    ids = {}
    for f in files:
        text = f.read_text(encoding="utf-8")
        keys = load_min(text)
        for req in REQUIRED:
            if req not in keys:
                errors.append(f"{f}: missing top-level '{req}'")
        if "condition:" not in text:
            errors.append(f"{f}: detection has no 'condition'")
        m = re.search(r"^id:\s*([0-9a-fA-F-]{36})\s*$", text, re.M)
        if not m:
            errors.append(f"{f}: 'id' is not a 36-char UUID")
        else:
            rid = m.group(1).lower()
            if rid in ids:
                errors.append(f"{f}: duplicate id {rid} (also {ids[rid]})")
            else:
                ids[rid] = f

    if errors:
        print("SIGMA LINT FAILED:")
        for e in errors:
            print("  -", e)
        return 1
    print(f"sigma lint OK: {len(files)} rule(s), {len(ids)} unique id(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
