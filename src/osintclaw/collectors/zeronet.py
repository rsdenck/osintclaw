from __future__ import annotations

from typing import Any

import requests

DEFAULT_TARGETS = [
    {"name": "ZeroHello", "address": "1HeLLo4uzjaLetFx6NH3PMwFP3qbRbTf3D"},
    {"name": "ZeroName", "address": "1Name2NXVi1RDPDgf5617UoW7xA6YrhM9F"},
    {"name": "ZeroBlog", "address": "1BLogC9LN4oPDcruNz3qo1ysa133E9AGg8"},
]


def collect(
    base_url: str = "http://127.0.0.1:43110",
    targets: list[dict[str, Any]] | None = None,
    timeout: int = 10,
) -> dict[str, Any]:
    targets = targets or DEFAULT_TARGETS
    items = []
    # check local ZeroNet availability
    available = False
    try:
        r = requests.get(base_url, timeout=timeout, headers={"User-Agent": "OSINTClaw/0.1"})
        available = r.status_code < 500
    except Exception:
        available = False

    for t in targets:
        name = t.get("name") or t.get("address")
        address = t.get("address")
        if not address:
            continue
        item: dict[str, Any] = {
            "name": name,
            "address": address,
            "url": f"{base_url.rstrip('/')}/{address}/",
        }
        if not available:
            item["result"] = {
                "ok": False,
                "error": f"ZeroNet local node not available at {base_url}",
            }
        else:
            try:
                r = requests.get(
                    item["url"], timeout=timeout, headers={"User-Agent": "OSINTClaw/0.1"}
                )
                item["result"] = {
                    "ok": r.status_code == 200,
                    "status_code": r.status_code,
                    "bytes": len(r.content),
                }
            except Exception as e:
                item["result"] = {"ok": False, "error": str(e)[:300]}
        items.append(item)

    ok = sum(1 for i in items if i.get("result", {}).get("ok"))
    return {
        "source": "zeronet",
        "ok": available,
        "base_url": base_url,
        "count": len(items),
        "reachable": ok,
        "unreachable": len(items) - ok,
        "items": items,
        "note": "Comparacao de alcance na rede ZeroNet via node local (ZeroFrame/HTTP local).",
    }
