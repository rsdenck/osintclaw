from __future__ import annotations

import json
import socket
from typing import Any


def collect(domains: list[str]) -> dict[str, Any]:
    results = []
    for domain in domains:
        item: dict[str, Any] = {"domain": domain, "addresses": [], "error": None}
        try:
            infos = socket.getaddrinfo(domain, None)
            addrs = sorted({info[4][0] for info in infos if info and info[4]})
            item["addresses"] = addrs
        except Exception as e:
            item["error"] = str(e)
        results.append(item)
    return {"source": "dns_inventory", "count": len(results), "items": results}
