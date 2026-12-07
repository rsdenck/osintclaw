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

    highlights = []
    if kev.get("ok"):
        items = kev.get("items", [])
        if items:
            top = items[0]
            highlights.append({
                "type": "kev",
                "severity": "high",
                "title": f"CISA KEV recente: {top.get('cveID', 'CVE')}",
                "detail": top.get("vulnerabilityName") or top.get("shortDescription") or "",
            })
    for d in dns.get("items", []):
        if d.get("error"):
            highlights.append({"type": "dns", "severity": "info", "title": f"DNS sem resolucao: {d.get('domain')}", "detail": d.get("error")})
    if telegram.get("ok"):
        highlights.append({"type": "telegram", "severity": "info", "title": "Telegram monitorado (somente leitura)", "detail": f"{telegram.get('count',0)} chats coletados"})
    elif telegram.get("error"):
        highlights.append({"type": "telegram", "severity": "warn", "title": "Telegram nao coletado", "detail": str(telegram.get("error"))[:200]})

    if onion:
        if onion.get("ok"):
            highlights.append({"type":"tor","severity":"info","title":"Tor/onion verificado","detail":f"{onion.get('reachable',0)}/{onion.get('count',0)} alvos acessiveis via {onion.get('proxy')}"})
        else:
            highlights.append({"type":"tor","severity":"warn","title":"Tor/onion nao verificado","detail":str(onion.get('note') or onion.get('error') or 'proxy indisponivel')[:200]})

    if darkweb:
        if darkweb.get("ok"):
            groups = darkweb.get("groups") or []
            top_group = groups[0][0] if groups else "-"
            highlights.append({
                "type": "darkweb",
                "severity": "high",
                "title": "Dark/deep web: vazamentos ransomware",
                "detail": f"{darkweb.get('count',0)} vitimas recentes; grupo com mais casos: {top_group}",
            })
        else:
            highlights.append({"type": "darkweb", "severity": "warn", "title": "Dark/deep web nao coletado", "detail": str(darkweb.get('error') or darkweb.get('note') or 'fonte indisponivel')[:200]})

    if zeronet:
        if zeronet.get("ok"):
            highlights.append({"type":"zeronet","severity":"info","title":"ZeroNet verificado","detail":f"{zeronet.get('reachable',0)}/{zeronet.get('count',0)} alvos acessiveis via {zeronet.get('base_url')}"})
        else:
            highlights.append({"type":"zeronet","severity":"warn","title":"ZeroNet nao verificado","detail":str(zeronet.get('note') or zeronet.get('error') or 'node local indisponivel')[:200]})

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
        },
    }
