"""scripts/scrub_stored_urls.py — one-off migration of URLs already stored under data/."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

_SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "scrub_stored_urls.py"
_spec = importlib.util.spec_from_file_location("scrub_stored_urls", _SCRIPT)
scrub_stored_urls = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(scrub_stored_urls)

SECRET = "SEKRET-TOKEN-123"


def test_dirty_files_are_cleaned_and_clean_files_left_byte_identical(tmp_path: Path) -> None:
    reports = tmp_path / "reports"
    reports.mkdir()
    dirty = reports / "acme.json"
    dirty.write_text(json.dumps({
        "scan_url": f"https://acme.example/?session={SECRET}",
        "metadata": {"pages_probed": [f"https://u:pw@acme.example/a#{SECRET}", "https://acme.example/b"]},
        "verdict": "ok — fine",
    }, indent=2))
    clean = tmp_path / "leaderboard.json"
    clean_bytes = json.dumps({"agents": [{"scan_host": "acme.example"}]}, indent=2).encode()
    clean.write_bytes(clean_bytes)
    (tmp_path / "notes.txt").write_text(f"https://acme.example/?k={SECRET}")  # not JSON: ignored

    counts = scrub_stored_urls.scrub_tree(tmp_path)

    assert counts == {"json_files": 2, "changed_files": 1, "changed_strings": 2}
    text = dirty.read_text()
    assert SECRET not in text and "u:pw" not in text
    assert "\\u2014" in text  # same encoding as the API's own writes (ensure_ascii)
    assert json.loads(text)["metadata"]["pages_probed"] == ["https://acme.example/a", "https://acme.example/b"]
    assert clean.read_bytes() == clean_bytes


def test_dry_run_counts_without_writing(tmp_path: Path) -> None:
    f = tmp_path / "r.json"
    f.write_text(json.dumps({"original_url": f"https://acme.example/?k={SECRET}"}))
    before = f.read_bytes()
    assert scrub_stored_urls.scrub_tree(tmp_path, write=False)["changed_strings"] == 1
    assert f.read_bytes() == before
