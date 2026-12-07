from __future__ import annotations

from typing import Any


def summarize(results: dict[str, Any]) -> dict[str, Any]:
    kev = results.get("cisa_kev", {})
    myrecon = results.get("myrecon", {})
    dns = results.get("dns_inventory", {})
    telegram = results.get("telegram_readonly", {})
    onion = results.get("onion_tor", {})
    zeronet = results.get("zeronet", {})
    darkweb = results.get("darkweb_cyber", {})
    nvd = results.get("nvd_recent", {})
    surface = results.get("surface_watch", {})
    vulners = results.get("vulners", {})

    highlights = []
    if vulners.get("ok"):
        items = vulners.get("items") or []
        if items:
            top = items[0]
            highlights.append(
                {
                    "type": "vulners",
                    "severity": str(top.get("priority", "info")).lower(),
                    "title": f"Vulners prioridade: {top.get('id', 'item')}",
                    "detail": f"score={top.get('priority_score', 0)} cvss={top.get('cvss_score', 0)} epss={top.get('epss', 0)}",
                }
            )
    elif vulners.get("note") or vulners.get("error") or vulners.get("errors"):
        highlights.append(
            {
                "type": "vulners",
                "severity": "info",
                "title": "Vulners nao consultado",
                "detail": str(
                    vulners.get("note")
                    or vulners.get("error")
                    or (vulners.get("errors") or ["erro"])[0]
                )[:200],
            }
        )

    if surface.get("ok"):
        issues = surface.get("issues", 0)
        highlights.append(
            {
                "type": "surface",
                "severity": "warn" if issues else "info",
                "title": "Superficie publica monitorada",
                "detail": f"{surface.get('count', 0)} alvos verificados, {issues} achados passivos de header/TLS",
            }
        )
    if nvd.get("ok"):
        items = nvd.get("items") or []
        if items:
            top = items[0]
            highlights.append(
                {
                    "type": "nvd",
                    "severity": "high"
                    if str(top.get("severity", "")).upper() in {"CRITICAL", "HIGH"}
                    else "info",
                    "title": f"CVE recente: {top.get('id', 'CVE')}",
                    "detail": f"{top.get('vendor', '-')}/{top.get('product', '-')} - {top.get('severity', 'UNKNOWN')} {top.get('score', 0)}",
                }
            )
    if kev.get("ok"):
        items = kev.get("items", [])
        if items:
            top = items[0]
            highlights.append(
                {
                    "type": "kev",
                    "severity": "high",
                    "title": f"CISA KEV recente: {top.get('cveID', 'CVE')}",
                    "detail": top.get("vulnerabilityName") or top.get("shortDescription") or "",
                }
            )
    for d in dns.get("items", []):
        if d.get("error"):
            highlights.append(
                {
                    "type": "dns",
                    "severity": "info",
                    "title": f"DNS sem resolucao: {d.get('domain')}",
                    "detail": d.get("error"),
                }
            )
    if telegram.get("ok"):
        highlights.append(
            {
                "type": "telegram",
                "severity": "info",
                "title": "Telegram monitorado (somente leitura)",
                "detail": f"{telegram.get('count', 0)} chats coletados",
            }
        )
    elif telegram.get("error"):
        highlights.append(
            {
                "type": "telegram",
                "severity": "warn",
                "title": "Telegram nao coletado",
                "detail": str(telegram.get("error"))[:200],
            }
        )

    if onion:
        if onion.get("ok"):
            highlights.append(
                {
                    "type": "tor",
                    "severity": "info",
                    "title": "Tor/onion verificado",
                    "detail": f"{onion.get('reachable', 0)}/{onion.get('count', 0)} alvos acessiveis via {onion.get('proxy')}",
                }
            )
        else:
            highlights.append(
                {
                    "type": "tor",
                    "severity": "warn",
                    "title": "Tor/onion nao verificado",
                    "detail": str(onion.get("note") or onion.get("error") or "proxy indisponivel")[
                        :200
                    ],
                }
            )

    if darkweb:
        if darkweb.get("ok"):
            groups = darkweb.get("groups") or []
            top_group = groups[0][0] if groups else "-"
            highlights.append(
                {
                    "type": "darkweb",
                    "severity": "high",
                    "title": "Dark/deep web: vazamentos ransomware",
                    "detail": f"{darkweb.get('count', 0)} vitimas recentes; grupo com mais casos: {top_group}",
                }
            )
        else:
            highlights.append(
                {
                    "type": "darkweb",
                    "severity": "warn",
                    "title": "Dark/deep web nao coletado",
                    "detail": str(
                        darkweb.get("error") or darkweb.get("note") or "fonte indisponivel"
                    )[:200],
                }
            )

    if zeronet:
        if zeronet.get("ok"):
            highlights.append(
                {
                    "type": "zeronet",
                    "severity": "info",
                    "title": "ZeroNet verificado",
                    "detail": f"{zeronet.get('reachable', 0)}/{zeronet.get('count', 0)} alvos acessiveis via {zeronet.get('base_url')}",
                }
            )
        else:
            highlights.append(
                {
                    "type": "zeronet",
                    "severity": "warn",
                    "title": "ZeroNet nao verificado",
                    "detail": str(
                        zeronet.get("note") or zeronet.get("error") or "node local indisponivel"
                    )[:200],
                }
            )

    return {
        "highlights": highlights,
        "counts": {
            "domains": dns.get("count", 0),
            "kev_items": kev.get("count", 0),
            "myrecon_items": myrecon.get("count", 0),
            "telegram_chats": telegram.get("count", 0),
            "tor_targets": onion.get("count", 0),
            "tor_reachable": onion.get("reachable", 0),
            "zeronet_targets": zeronet.get("count", 0),
            "zeronet_reachable": zeronet.get("reachable", 0),
            "darkweb_victims": darkweb.get("count", 0),
            "darkweb_total": darkweb.get("total_available", 0),
            "cve_recent": nvd.get("count", 0),
            "cve_matched": nvd.get("matched", 0),
            "cve_critical": dict(nvd.get("severities") or []).get("CRITICAL", 0),
            "cve_high": dict(nvd.get("severities") or []).get("HIGH", 0),
            "cve_vendors": len(nvd.get("vendors") or []),
            "surface_targets": surface.get("count", 0),
            "surface_issues": surface.get("issues", 0),
            "vulners_items": vulners.get("count", 0),
            "vulners_critical": len(
                [i for i in (vulners.get("items") or []) if i.get("priority") == "critical"]
            ),
            "vulners_high": len(
                [i for i in (vulners.get("items") or []) if i.get("priority") == "high"]
            ),
        },
    }
