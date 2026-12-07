from __future__ import annotations

from collections import Counter
from typing import Any

import requests

RANSOMWARE_LIVE = "https://api.ransomware.live/v2/recentvictims"


def _safe_item(raw: dict[str, Any]) -> dict[str, Any]:
    # Publish indicators only. Do not expose claim/onion URLs or personal data dumps.
    return {
        "group": raw.get("group") or raw.get("group_name") or "unknown",
        "victim": raw.get("victim") or raw.get("post_title") or "unknown",
        "country": raw.get("country") or "",
        "activity": raw.get("activity") or "",
        "attackdate": raw.get("attackdate") or raw.get("discovered") or "",
        "data_size": raw.get("data_size"),
        "source": "ransomware.live",
    }


def collect(
    limit: int = 20, timeout: int = 20, keywords: list[str] | None = None
) -> dict[str, Any]:
    keywords = [k.lower() for k in (keywords or []) if k]
    try:
        r = requests.get(RANSOMWARE_LIVE, timeout=timeout, headers={"User-Agent": "OSINTClaw/0.1"})
        r.raise_for_status()
        data = r.json()
    except Exception as e:
        return {
            "source": "darkweb_cyber",
            "ok": False,
            "count": 0,
            "items": [],
            "error": str(e)[:300],
            "note": "Falha ao consultar fontes publicas de vazamento ransomware.",
        }

    if not isinstance(data, list):
        return {
            "source": "darkweb_cyber",
            "ok": False,
            "count": 0,
            "items": [],
            "error": "unexpected payload",
        }

    items = [_safe_item(x) for x in data if isinstance(x, dict)]
    if keywords:
        matched = []
        for it in items:
            hay = f"{it.get('victim', '')} {it.get('group', '')} {it.get('activity', '')}".lower()
            if any(k in hay for k in keywords):
                it["keyword_match"] = True
                matched.append(it)
        if matched:
            items = matched + [it for it in items if not it.get("keyword_match")]

    selected = items[: max(1, limit)]
    groups = Counter(it.get("group", "unknown") for it in items)
    countries = Counter(it.get("country", "") for it in items if it.get("country"))
    return {
        "source": "darkweb_cyber",
        "ok": True,
        "count": len(selected),
        "total_available": len(items),
        "groups": groups.most_common(10),
        "countries": countries.most_common(10),
        "items": selected,
        "note": "Inteligencia publica de leak sites ransomware. Sem URLs de claim, sem dados pessoais e sem interacao.",
    }
