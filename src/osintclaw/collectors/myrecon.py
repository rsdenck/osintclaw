from __future__ import annotations

import requests


def collect(limit: int = 20) -> dict:
    url = "https://www.myrecon.xyz/data/v1/latest.json"
    try:
        r = requests.get(
            url,
            timeout=20,
            headers={"User-Agent": "OSINTClaw/0.1 (+https://denck.pro/security/osintclaw)"},
        )
        r.raise_for_status()
        data = r.json()
        items = data if isinstance(data, list) else data.get("data") or data.get("items") or []
        return {
            "source": "myrecon",
            "ok": True,
            "url": url,
            "count": len(items[:limit]),
            "items": items[:limit],
        }
    except Exception as e:
        return {
            "source": "myrecon",
            "ok": False,
            "url": url,
            "error": str(e),
            "count": 0,
            "items": [],
        }
