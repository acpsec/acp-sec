"""acpsec_api.url_hygiene — a user-supplied URL keeps only scheme://host[:port]/path.

Userinfo (``user:pass@``), query strings and fragments can carry credentials
(``?apikey=``, ``#access_token=``), so they are dropped before a URL is stored
or served.
"""

from __future__ import annotations

from acpsec_api.url_hygiene import clean_url, scrub_scan_result, scrub_urls_in_text


def test_clean_url_drops_userinfo() -> None:
    assert clean_url("https://user:pw@example.com/a") == "https://example.com/a"


def test_clean_url_drops_query_and_fragment() -> None:
    assert clean_url("https://example.com/a/b?apikey=SEKRET#access_token=T") == "https://example.com/a/b"


def test_clean_url_keeps_scheme_port_and_path() -> None:
    assert clean_url("http://example.com:8080/x/y/") == "http://example.com:8080/x/y/"


def test_clean_url_reads_a_schemeless_value_as_https() -> None:
    # The scanner fetches a scheme-less URL as https:// (scanner._fetch_website).
    assert clean_url("user:pw@example.com/p?q=1") == "https://example.com/p"
    assert clean_url("example.com") == "https://example.com"


def test_clean_url_empty_stays_empty() -> None:
    assert clean_url("") == ""
    assert clean_url("   ") == ""


def test_clean_url_unparseable_still_loses_userinfo_and_query() -> None:
    out = clean_url("https://u:p@[::1/x?k=SEKRET")  # invalid IPv6 -> urlsplit raises
    assert "u:p" not in out
    assert "SEKRET" not in out


def test_scrub_urls_in_text_cleans_every_url_and_keeps_the_rest() -> None:
    text = "Fetch failed for https://u:p@h.example/x?k=SEKRET (timeout); see http://b.example/#tok"
    out = scrub_urls_in_text(text)
    assert out == "Fetch failed for https://h.example/x (timeout); see http://b.example/"


def test_scrub_urls_in_text_leaves_plain_text_alone() -> None:
    assert scrub_urls_in_text("My Agent v2") == "My Agent v2"


def test_scrub_scan_result_cleans_nested_fields_in_place() -> None:
    data = {
        "agent_name": "https://user:pw@example.com/?apikey=SEKRET",
        "scan_url": "https://example.com/?session=SEKRET",
        "original_url": "https://user:pw@example.com/deep/path?x=1",
        "verdict": "Fetch failed — https://example.com/?apikey=SEKRET unreachable",
        "final_score": 42,
        "metadata": {
            "target_url": "https://example.com/?session=SEKRET",
            "pages_probed": ["https://example.com/a?k=SEKRET", "https://example.com/b"],
        },
        "parent_signals": {"security_txt_url": "https://parent.example/.well-known/security.txt#SEKRET"},
    }
    out = scrub_scan_result(data)
    assert out is data
    assert "SEKRET" not in repr(data)
    assert "user:pw" not in repr(data)
    assert data["original_url"] == "https://example.com/deep/path"
    assert data["metadata"]["pages_probed"] == ["https://example.com/a", "https://example.com/b"]
    assert data["final_score"] == 42
