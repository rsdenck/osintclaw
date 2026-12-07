from __future__ import annotations

from typing import Any


def _f(value: Any, default: float = 0.0) -> float:
    try:
        if value is None or value == "":
            return default
        return float(value)
    except (TypeError, ValueError):
        return default


def score_item(item: dict[str, Any]) -> dict[str, Any]:
    """Calcula prioridade defensiva usando metricas estilo Vulners (CVSS/EPSS)."""
    cvss = _f(item.get("cvss_score"), 0.0)
    epss = _f(item.get("epss"), 0.0)
    # EPSS e probabilidade [0-1]; CVSS [0-10]. Peso maior para exploitabilidade esperada.
    score = (cvss / 10.0) * 60.0 + epss * 40.0
    if item.get("type") == "exploit" or item.get("has_exploit"):
        score += 10.0
    score = max(0.0, min(100.0, round(score, 2)))

    if score >= 80 or (cvss >= 9.0 and epss >= 0.2):
        priority = "critical"
    elif score >= 60 or cvss >= 7.0:
        priority = "high"
    elif score >= 35:
        priority = "medium"
    else:
        priority = "low"

    return {
        "priority_score": score,
        "priority": priority,
        "cvss_score": cvss,
        "epss": epss,
    }


def enrich_items(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    enriched = []
    for item in items:
        merged = dict(item)
        merged.update(score_item(merged))
        enriched.append(merged)
    enriched.sort(
        key=lambda x: (x.get("priority_score", 0), x.get("cvss_score", 0), x.get("epss", 0)),
        reverse=True,
    )
    return enriched
