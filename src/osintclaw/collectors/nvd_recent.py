from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlencode

import requests


NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

DEFAULT_WATCHLIST = [
    "microsoft", "windows", "azure", "exchange", "sharepoint",
    "google", "chrome", "android", "chromium",
    "nvidia",
    "oracle", "cisco", "fortinet", "ivanti", "sap", "vmware",
    "apache", "linux", "openssl", "citrix", "adobe",
    "gov.br", "government", "federal", "prefeitura", "ministerio", "tribunal",
    "brasil", "brazil", "serpro", "dataprev", "petrobras", "embraer",
]


def _severity(cve: dict[str, Any]) -> str:
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        arr = metrics.get(key) or []
        for m in arr:
            sev = (m.get("cvssData") or {}).get("baseSeverity") or m.get("baseSeverity")
            if sev:
                return str(sev).upper()
    return "UNKNOWN"


def _score(cve: dict[str, Any]) -> float:
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        arr = metrics.get(key) or []
        for m in arr:
            score = (m.get("cvssData") or {}).get("baseScore")
            if score is not None:
                try:
                    return float(score)
                except Exception:
                    pass
    return 0.0


def _vendor_product(cve: dict[str, Any]) -> tuple[str, str]:
    for conf in cve.get("configurations") or []:
        for node in conf.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                criteria = match.get("criteria") or ""
                parts = criteria.split(":")
                if len(parts) >= 5:
                    return parts[3], parts[4]
    return "unknown", "unknown"


def _description(cve: dict[str, Any]) -> str:
    for d in cve.get("descriptions") or []:
        if d.get("lang") == "en":
            return str(d.get("value") or "")
    return ""


def collect(days: int = 7, limit: int = 30, timeout: int = 30, watchlist: list[str] | None = None) -> dict[str, Any]:
    watch = [w.lower() for w in (watchlist or DEFAULT_WATCHLIST) if w]
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=max(1, days))
    params = {
        "pubStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000"),
        "pubEndDate": end.strftime("%Y-%m-%dT%H:%M:%S.999"),
        "resultsPerPage": 200,
    }
    try:
        r = requests.get(f"{NVD_API}?{urlencode(params)}", timeout=timeout, headers={"User-Agent": "OSINTClaw/0.1"})
        r.raise_for_status()
        payload = r.json()
    except Exception as e:
        return {"source": "nvd_recent", "ok": False, "count": 0, "items": [], "error": str(e)[:300]}

    items = []
    for row in payload.get("vulnerabilities") or []:
        cve = row.get("cve") or {}
        vendor, product = _vendor_product(cve)
        desc = _description(cve)
        hay = f"{vendor} {product} {desc}".lower()
        matched = [w for w in watch if w in hay]
        if not matched:
            continue
        vendor_name = vendor
        product_name = product
        if vendor_name == "unknown":
            for w in ("microsoft","google","nvidia","oracle","cisco","fortinet","ivanti","sap","vmware","apache","linux","openssl","citrix","adobe","apple","cloudflare","github","brazil","gov.br"):
                if w in matched:
                    vendor_name = w
                    break
            if vendor_name == "unknown":
                vendor_name = matched[0]
        if product_name == "unknown":
            for w in ("windows","chrome","android","exchange","sharepoint","azure","linux","apache","openssl","sap"):
                if w in matched:
                    product_name = w
                    break
            if product_name == "unknown":
                product_name = vendor_name
        items.append({
            "id": cve.get("id"),
            "published": cve.get("published"),
            "lastModified": cve.get("lastModified"),
            "status": cve.get("vulnStatus"),
            "severity": _severity(cve),
            "score": _score(cve),
            "vendor": vendor_name,
            "product": product_name,
            "watch": sorted(set(matched))[:5],
            "description": desc[:360],
            "source": "nvd",
        })

    items.sort(key=lambda x: (x.get("score", 0), x.get("published") or ""), reverse=True)
    selected = items[: max(1, limit)]
    vendors = Counter(i.get("vendor", "unknown") for i in items)
    severities = Counter(i.get("severity", "UNKNOWN") for i in items)
    return {
        "source": "nvd_recent",
        "ok": True,
        "count": len(selected),
        "total_recent": payload.get("totalResults", 0),
        "matched": len(items),
        "vendors": vendors.most_common(12),
        "severities": severities.most_common(),
        "items": selected,
        "note": "Ultimas CVEs publicas filtradas por fornecedores e setores monitorados.",
    }
