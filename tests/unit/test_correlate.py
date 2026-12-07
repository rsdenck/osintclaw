from __future__ import annotations

from osintclaw.analyzers.correlate import summarize


def test_summarize_counts_and_highlights() -> None:
    results = {
        "cisa_kev": {
            "ok": True,
            "count": 2,
            "items": [{"cveID": "CVE-2026-0001", "vulnerabilityName": "Test"}],
        },
        "dns_inventory": {"count": 1, "items": [{"domain": "example.com", "error": "timeout"}]},
        "telegram_readonly": {"ok": True, "count": 3},
        "darkweb_cyber": {
            "ok": True,
            "count": 1,
            "total_available": 10,
            "groups": [["lockbit", 5]],
        },
        "nvd_recent": {
            "ok": True,
            "count": 1,
            "matched": 2,
            "vendors": [["microsoft", 1]],
            "severities": [["HIGH", 1]],
            "items": [
                {
                    "id": "CVE-2026-0002",
                    "vendor": "microsoft",
                    "product": "windows",
                    "severity": "HIGH",
                    "score": 8.8,
                }
            ],
        },
        "surface_watch": {"ok": True, "count": 2, "issues": 3},
        "onion_tor": {"ok": False, "count": 2, "reachable": 0},
        "zeronet": {"ok": False, "count": 2, "reachable": 0},
    }
    out = summarize(results)
    assert out["counts"]["kev_items"] == 2
    assert out["counts"]["domains"] == 1
    assert out["counts"]["telegram_chats"] == 3
    assert out["counts"]["darkweb_victims"] == 1
    assert out["counts"]["cve_recent"] == 1
    assert out["counts"]["surface_issues"] == 3
    assert any(h["type"] == "kev" for h in out["highlights"])
    assert any(h["type"] == "nvd" for h in out["highlights"])


def test_summarize_empty() -> None:
    out = summarize({})
    assert out["counts"]["kev_items"] == 0
    assert isinstance(out["highlights"], list)
