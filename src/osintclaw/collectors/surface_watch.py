from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import requests

DEFAULT_TARGETS = [
    {"name": "Microsoft", "url": "https://www.microsoft.com", "sector": "big-tech"},
    {"name": "Google", "url": "https://www.google.com", "sector": "big-tech"},
    {"name": "Plataforma de GPU/IA", "url": "https://www.nvidia.com", "sector": "big-tech"},
    {"name": "Apple", "url": "https://www.apple.com", "sector": "big-tech"},
    {"name": "AWS", "url": "https://aws.amazon.com", "sector": "cloud"},
    {"name": "Cloudflare", "url": "https://www.cloudflare.com", "sector": "cloud"},
    {"name": "Gov.br", "url": "https://www.gov.br", "sector": "governo-br"},
    {"name": "Banco Central", "url": "https://www.bcb.gov.br", "sector": "governo-br"},
    {"name": "STF", "url": "https://portal.stf.jus.br", "sector": "governo-br"},
    {"name": "Petrobras", "url": "https://petrobras.com.br", "sector": "empresa-br"},
    {"name": "Itau", "url": "https://www.itau.com.br", "sector": "empresa-br"},
    {"name": "Banco do Brasil", "url": "https://www.bb.com.br", "sector": "empresa-br"},
]


def _tls_days_left(hostname: str, timeout: int = 8) -> int | None:
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
        not_after = cert.get("notAfter")
        if not not_after:
            return None
        exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        return (exp - datetime.now(timezone.utc)).days
    except Exception:
        return None


def _check(url: str, timeout: int = 12) -> dict[str, Any]:
    parsed = urlparse(url)
    host = parsed.hostname or url
    headers = {
        "User-Agent": "OSINTClaw/0.1 (+defensive surface watch; authorized public monitoring)"
    }
    item: dict[str, Any] = {"url": url, "host": host, "ok": False}
    try:
        r = requests.get(url, timeout=timeout, headers=headers, allow_redirects=True)
        h = {k.lower(): v for k, v in r.headers.items()}
        item.update(
            {
                "ok": True,
                "status_code": r.status_code,
                "final_url": r.url,
                "server": (h.get("server") or "")[:120],
                "content_type": (h.get("content-type") or "")[:120],
                "security_headers": {
                    "strict-transport-security": bool(h.get("strict-transport-security")),
                    "content-security-policy": bool(h.get("content-security-policy")),
                    "x-frame-options": bool(h.get("x-frame-options")),
                    "x-content-type-options": bool(h.get("x-content-type-options")),
                    "referrer-policy": bool(h.get("referrer-policy")),
                    "permissions-policy": bool(h.get("permissions-policy")),
                },
                "tls_days_left": _tls_days_left(host, timeout=min(timeout, 8)),
            }
        )
        missing = [k for k, v in item["security_headers"].items() if not v]
        item["missing_security_headers"] = missing
        item["score"] = max(0, 100 - (len(missing) * 8) - (10 if r.status_code >= 400 else 0))
        findings = []
        for m in missing:
            findings.append({"type": "header_missing", "severity": "low", "detail": m})
        if item["tls_days_left"] is not None and item["tls_days_left"] < 15:
            findings.append(
                {
                    "type": "tls_expiring",
                    "severity": "medium",
                    "detail": f"{item['tls_days_left']} dias",
                }
            )
        if r.status_code >= 500:
            findings.append(
                {"type": "http_error", "severity": "medium", "detail": str(r.status_code)}
            )
        item["findings"] = findings
    except Exception as e:
        item["error"] = str(e)[:200]
        item["findings"] = [{"type": "fetch_error", "severity": "info", "detail": item["error"]}]
        item["score"] = 0
    return item


def collect(targets: list[dict[str, Any]] | None = None, timeout: int = 12) -> dict[str, Any]:
    targets = targets or DEFAULT_TARGETS
    items = []
    for t in targets[:30]:
        url = t.get("url")
        if not url:
            continue
        row = _check(url, timeout=timeout)
        row["name"] = t.get("name") or row.get("host")
        row["sector"] = t.get("sector", "unknown")
        items.append(row)
    ok = [i for i in items if i.get("ok")]
    issues = sum(len(i.get("findings") or []) for i in items)
    avg = round(sum(i.get("score", 0) for i in items) / len(items), 1) if items else 0
    return {
        "source": "surface_watch",
        "ok": True,
        "count": len(items),
        "ok_count": len(ok),
        "issues": issues,
        "average_score": avg,
        "items": items,
    }
