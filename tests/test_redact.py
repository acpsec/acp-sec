"""acpsec.redact.redact_secrets — error text made safe for local logs."""

from __future__ import annotations

from acpsec.redact import redact_secrets

KEY = "BASESCAN-TEST-KEY-123"


def test_known_secret_values_are_removed() -> None:
    assert KEY not in redact_secrets(f"key was {KEY}", secrets=[KEY])


def test_urls_keep_only_scheme_and_host() -> None:
    out = redact_secrets("GET https://base-mainnet.g.alchemy.com/v2/abc123?x=1 failed")
    assert "abc123" not in out
    assert "x=1" not in out
    assert "https://base-mainnet.g.alchemy.com" in out


def test_key_value_pairs_are_masked() -> None:
    out = redact_secrets("params apikey=ZZZ999 api_key=YYY888 token: XXX777")
    for value in ("ZZZ999", "YYY888", "XXX777"):
        assert value not in out


def test_short_or_empty_secrets_do_not_wipe_the_text() -> None:
    assert redact_secrets("scan failed", secrets=["", "a"]) == "scan failed"
