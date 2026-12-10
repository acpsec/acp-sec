#!/usr/bin/env python3
"""One-off migration: clean URLs already stored under data/.

Applies acpsec_api.url_hygiene (no userinfo, query or fragment) to every string
in every JSON file below the given directory — the same rule the API now
applies before it stores or serves a URL. Unchanged files are not rewritten;
changed ones are written atomically in the API's own format (indent=2,
ASCII-escaped). Prints counts only, never content.

    python scripts/scrub_stored_urls.py [data_dir] [--dry-run]
"""

from __future__ import annotations

import argparse
import copy
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from acpsec_api.url_hygiene import scrub_scan_result  # noqa: E402
from acpsec_api.utils import atomic_write_text  # noqa: E402


def _changed_strings(before, after) -> int:
    if isinstance(before, dict):
        return sum(_changed_strings(v, after[k]) for k, v in before.items())
    if isinstance(before, list):
        return sum(_changed_strings(b, a) for b, a in zip(before, after))
    return int(isinstance(before, str) and before != after)


def scrub_tree(root: Path, write: bool = True) -> dict[str, int]:
    """Clean every ``*.json`` under ``root``; returns file/string counts."""
    counts = {"json_files": 0, "changed_files": 0, "changed_strings": 0}
    for path in sorted(root.rglob("*.json")):
        counts["json_files"] += 1
        raw = path.read_text()
        original = json.loads(raw)
        cleaned = scrub_scan_result(copy.deepcopy(original))
        changed = _changed_strings(original, cleaned)
        if not changed:
            continue
        counts["changed_files"] += 1
        counts["changed_strings"] += changed
        if write:
            newline = "\n" if raw.endswith("\n") else ""
            atomic_write_text(path, json.dumps(cleaned, indent=2) + newline)
    return counts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("data_dir", nargs="?", default=str(Path(__file__).resolve().parent.parent / "data"))
    parser.add_argument("--dry-run", action="store_true", help="count only, write nothing")
    args = parser.parse_args(argv)
    counts = scrub_tree(Path(args.data_dir), write=not args.dry_run)
    print(json.dumps({"dry_run": args.dry_run, **counts}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
