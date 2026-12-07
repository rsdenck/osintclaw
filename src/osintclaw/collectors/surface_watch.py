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
    {"name": "Itaú", "url": "https://www.itau.com.br", "sector": "empresa-br"},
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


def collect(targets: list[dict[str, Any]] | None = None, timeout: int = 12) -> dict[str, Any]:
    targets = targets or DEFAULT_TARGETS
    items = []
    issues = 0
    for t in targets:
        name = t.get("name") or t.get("url")
        url = t.get("url")
        sector = t.get("sector") or "public"
        if not url:
            continue
        host = urlparse(url).hostname or ""
        item: dict[str, Any] = {"name": name, "url": url, "host": host, "sector": sector, "findings": []}
        try:
            r = requests.get(url, timeout=timeout, allow_redirects=True, headers={"User-Agent": "OSINTClaw/0.1"})
            headers = {k.lower(): v for k, v in r.headers.items()}
            item["status_code"] = r.status_code
            item["final_url"] = str(r.url)
            # passive header checks
            checks = [
                ("strict-transport-security", "HSTS ausente"),
                ("content-security-policy", "CSP ausente"),
                ("x-frame-options", "X-Frame-Options ausente"),
                ("x-content-type-options", "X-Content-Type-Options ausente"),
                ("referrer-policy", "Referrer-Policy ausente"),
                ("permissions-policy", "Permissions-Policy ausente"),
            ]
            for h, label in checks:
                if h not in headers:
                    item["findings"].append({"type": "header_missing", "severity": "low", "detail": label})
            if "server" in headers:
                item["findings"].append({"type": "server_banner", "severity": "info", "detail": f"Server: {str(headers.get('server'))[:80]}"})
            tls_days = _tls_days_left(host, timeout=min(timeout, 8)) if url.startswith("https://") else None
            if tls_days is not None:
                item["tls_days_left"] = tls_days
                if tls_days < 0:
                    item["findings"].append({"type": "tls_expired", "severity": "high", "detail": f"Certificado TLS expirado ({tls_days} dias)"})
                elif tls_days <= 15:
                    item["findings"].append({"type": "tls_expiring", "severity": "medium", "detail": f"Certificado TLS expira em {tls_days} dias"})
            item["ok"] = True
        except Exception as e:
            item["ok"] = False
            item["error"] = str(e)[:220]
            item["findings"].append({"type": "unreachable", "severity": "info", "detail": "Alvo nao respondeu no tempo limite"})
        item["finding_count"] = len(item["findings"])
        issues += sum(1 for f in item["findings"] if f.get("severity") in {"low","medium","high","critical"})
        items.append(item)

    return {
        "source": "surface_watch",
        "ok": True,
        "count": len(items),
        "issues": issues,
        "items": items,
        "note": "Monitoramento passivo de superficie publica (headers/TLS/disponibilidade). Sem exploracao.",
    }
