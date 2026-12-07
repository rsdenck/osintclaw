from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlencode

import requests

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

DEFAULT_WATCHLIST = [
    "microsoft",
    "windows",
    "azure",
    "exchange",
    "sharepoint",
    "google",
    "chrome",
    "android",
    "chromium",
    "nvidia",
    "oracle",
    "cisco",
    "fortinet",
    "ivanti",
    "sap",
    "vmware",
    "apache",
    "linux",
    "openssl",
    "citrix",
    "adobe",
    "gov.br",
    "government",
    "federal",
    "prefeitura",
    "ministerio",
    "tribunal",
    "brasil",
    "brazil",
    "serpro",
    "dataprev",
    "petrobras",
    "embraer",
]


def _vendor_product(cve: dict[str, Any]) -> tuple[str, str]:
    configs = cve.get("configurations", [])
    for cfg in configs:
        for node in cfg.get("nodes", []):
            for m in node.get("cpeMatch", []):
                crit = m.get("criteria", "")
                parts = crit.split(":")
                if len(parts) >= 5 and parts[0].startswith("cpe:"):
                    vendor = parts[3]
                    product = parts[4]
                    if vendor not in ("*", "-"):
                        return vendor, product
    return "unknown", "unknown"


def _severity(cve: dict[str, Any]) -> tuple[str, float]:
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        arr = metrics.get(key) or []
        if arr:
            data = arr[0].get("cvssData", {})
            sev = data.get("baseSeverity") or arr[0].get("baseSeverity") or "UNKNOWN"
            score = float(data.get("baseScore") or 0)
            return str(sev).upper(), score
    return "UNKNOWN", 0.0


def _description(cve: dict[str, Any]) -> str:
    for d in cve.get("descriptions", []):
        if d.get("lang") == "en":
            return (d.get("value") or "")[:280]
    desc = cve.get("descriptions", [])
    return (desc[0].get("value") if desc else "")[:280]


def collect(
    days: int = 7,
    limit: int = 30,
    watchlist: list[str] | None = None,
    timeout: int = 20,
) -> dict[str, Any]:
    watch = [w.lower() for w in (watchlist or DEFAULT_WATCHLIST) if w]
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=max(1, days))
    params = {
        "pubStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000"),
        "pubEndDate": end.strftime("%Y-%m-%dT%H:%M:%S.000"),
        "resultsPerPage": 2000,
    }
    url = f"{NVD_API}?{urlencode(params)}"
    try:
        r = requests.get(url, timeout=timeout, headers={"User-Agent": "OSINTClaw/0.1 (+defensive)"})
        r.raise_for_status()
        data = r.json()
        vulns = data.get("vulnerabilities", [])
        items = []
        for wrap in vulns:
            cve = wrap.get("cve", {})
            cve_id = cve.get("id")
            vendor, product = _vendor_product(cve)
            sev, score = _severity(cve)
            desc = _description(cve)
            text = f"{cve_id} {vendor} {product} {desc}".lower()
            matched = [w for w in watch if w in text]
            if not matched:
                continue
            items.append(
                {
                    "id": cve_id,
                    "vendor": vendor,
                    "product": product,
                    "severity": sev,
                    "score": score,
                    "published": (cve.get("published") or "")[:19],
                    "watch_hits": matched[:6],
                    "description": desc,
                    "status": cve.get("vulnStatus"),
                }
            )
        sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
        items.sort(key=lambda x: (sev_order.get(x["severity"], 9), -x["score"], x["published"]))
        top = items[:limit]
        vendors = Counter(i["vendor"] for i in top if i["vendor"] != "unknown")
        products = Counter(f"{i['vendor']}/{i['product']}" for i in top if i["vendor"] != "unknown")
        severities = Counter(i["severity"] for i in top)
        return {
            "source": "nvd_recent",
            "ok": True,
            "count": len(top),
            "matched": len(items),
            "total_scanned": len(vulns),
            "days": days,
            "vendors": vendors.most_common(10),
            "products": products.most_common(10),
            "severities": severities.most_common(),
            "items": top,
            "total_available": data.get("totalResults", len(vulns)),
        }
    except Exception as e:
        return {
            "source": "nvd_recent",
            "ok": False,
            "error": str(e),
            "count": 0,
            "items": [],
            "vendors": [],
            "products": [],
            "severities": [],
        }
