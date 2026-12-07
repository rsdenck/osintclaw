from __future__ import annotations

from osintclaw.analyzers.vulners_metrics import enrich_items, score_item


def test_score_item_critical() -> None:
    out = score_item({"cvss_score": 9.8, "epss": 0.7, "type": "cve"})
    assert out["priority"] == "critical"
    assert out["priority_score"] >= 80


def test_enrich_items_sorts() -> None:
    items = [
        {"id": "low", "cvss_score": 2.0, "epss": 0.01},
        {"id": "high", "cvss_score": 9.0, "epss": 0.5},
    ]
    out = enrich_items(items)
    assert out[0]["id"] == "high"
    assert out[0]["priority_score"] > out[1]["priority_score"]
