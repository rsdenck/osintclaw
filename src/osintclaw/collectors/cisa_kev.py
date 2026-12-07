from __future__ import annotations

import requests


def collect(limit: int = 20) -> dict:
    url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    try:
        r = requests.get(
            url,
            timeout=30,
            headers={"User-Agent": "OSINTClaw/0.1 (+https://denck.pro/security/osintclaw)"},
        )
        r.raise_for_status()
        data = r.json()
        vulns = data.get("vulnerabilities", [])
        vulns = sorted(vulns, key=lambda x: x.get("dateAdded", ""), reverse=True)[:limit]
        return {
            "source": "cisa_kev",
            "ok": True,
            "url": url,
            "catalogVersion": data.get("catalogVersion"),
            "count": len(vulns),
            "items": vulns,
        }
    except Exception as e:
        return {
            "source": "cisa_kev",
            "ok": False,
            "url": url,
            "error": str(e),
            "count": 0,
            "items": [],
        }
