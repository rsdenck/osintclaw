from __future__ import annotations

from typing import Any

import requests

VULNERS_API = "https://vulners.com/api/v3"


def _post(endpoint: str, payload: dict[str, Any], timeout: int) -> dict[str, Any]:
    r = requests.post(f"{VULNERS_API}/{endpoint.lstrip('/')}", json=payload, timeout=timeout)
    r.raise_for_status()
    data = r.json()
    if data.get("result") != "OK":
        raise RuntimeError(str(data.get("error") or data.get("result") or "vulners api error"))
    return data.get("data") or {}


def _normalize(item: dict[str, Any]) -> dict[str, Any]:
    source = item.get("_source") or item
    cvss = source.get("cvss") or {}
    if not isinstance(cvss, dict):
        cvss = {"score": cvss}
    epss = source.get("epss") or []
    epss_score = None
    if isinstance(epss, list) and epss:
        first = epss[0] if isinstance(epss[0], dict) else {}
        epss_score = first.get("epss")
    elif isinstance(epss, dict):
        epss_score = epss.get("epss")
    return {
        "id": source.get("id") or source.get("bulletinID"),
        "type": source.get("type") or source.get("bulletinType"),
        "title": source.get("title"),
        "published": source.get("published"),
        "modified": source.get("modified"),
        "cvss_score": cvss.get("score")
        or source.get("cvss3", {}).get("cvssV3", {}).get("baseScore")
        if isinstance(source.get("cvss3"), dict)
        else cvss.get("score"),
        "cvss_severity": (
            cvss.get("severity") or source.get("cvss3", {}).get("cvssV3", {}).get("baseSeverity")
            if isinstance(source.get("cvss3"), dict)
            else None
        ),
        "epss": epss_score,
        "vhref": source.get("vhref") or source.get("href"),
        "source": source.get("sourceData", {}).get("id")
        if isinstance(source.get("sourceData"), dict)
        else source.get("source"),
    }


def collect(
    api_key: str = "",
    queries: list[str] | None = None,
    limit: int = 10,
    timeout: int = 20,
) -> dict[str, Any]:
    if not api_key or api_key.startswith("${"):
        return {
            "source": "vulners",
            "ok": False,
            "count": 0,
            "items": [],
            "queries": [],
            "note": "VULNERS_API_KEY ausente (config local/env)",
        }

    queries = [
        q
        for q in (queries or ["type:cve AND (cvss.score:[9 TO 10] OR epss.score:[0.5 TO 1])"])
        if q and str(q).strip()
    ]
    items: list[dict[str, Any]] = []
    seen: set[str] = set()
    errors: list[str] = []
    for q in queries[:10]:
        try:
            data = _post(
                "search/lucene/",
                {"query": q, "size": max(1, min(limit, 50)), "apiKey": api_key},
                timeout,
            )
            for raw in (data.get("search") or [])[:limit]:
                norm = _normalize(raw)
                ident = str(norm.get("id") or "")
                if ident and ident in seen:
                    continue
                if ident:
                    seen.add(ident)
                items.append(norm)
        except Exception as e:
            errors.append(f"{q[:60]}: {type(e).__name__}")

    items = sorted(
        items,
        key=lambda x: (
            float(x.get("cvss_score") or 0),
            float(x.get("epss") or 0),
            str(x.get("published") or ""),
        ),
        reverse=True,
    )[:limit]
    return {
        "source": "vulners",
        "ok": len(errors) == 0,
        "count": len(items),
        "queries": queries,
        "items": items,
        "errors": errors[:10],
    }
