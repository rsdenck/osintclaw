from __future__ import annotations

import shutil
import subprocess
from typing import Any

import requests

DEFAULT_TARGETS = [
    # exemplos publicos (podem ser ajustados no config local)
    {
        "name": "Tor Project",
        "url": "http://2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion/",
    },
    {
        "name": "DuckDuckGo",
        "url": "https://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion/",
    },
]


def _tor_socks() -> str | None:
    # common local tor socks
    for hostport in ("127.0.0.1:9050", "127.0.0.1:9150"):
        host, port = hostport.split(":")
        try:
            import socket

            s = socket.create_connection((host, int(port)), timeout=1)
            s.close()
            return f"socks5h://{hostport}"
        except Exception:
            continue
    return None


def _check_with_requests(url: str, proxy: str, timeout: int = 25) -> dict[str, Any]:
    try:
        r = requests.get(
            url,
            timeout=timeout,
            proxies={"http": proxy, "https": proxy},
            headers={"User-Agent": "OSINTClaw/0.1"},
            allow_redirects=True,
        )
        return {
            "ok": True,
            "status_code": r.status_code,
            "final_url": str(r.url),
            "bytes": len(r.content),
        }
    except Exception as e:
        return {"ok": False, "error": str(e)[:300]}


def _check_with_curl(url: str, proxy: str, timeout: int = 25) -> dict[str, Any]:
    curl = shutil.which("curl")
    if not curl:
        return {"ok": False, "error": "curl not found"}
    cmd = [
        curl,
        "-sS",
        "-L",
        "--socks5-hostname",
        proxy.replace("socks5h://", ""),
        "-o",
        "/dev/null",
        "-w",
        "%{http_code}",
        "--max-time",
        str(timeout),
        url,
    ]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 5)
        if p.returncode != 0:
            return {"ok": False, "error": (p.stderr or p.stdout).strip()[:300], "rc": p.returncode}
        code = int((p.stdout or "0").strip() or "0")
        return {"ok": code > 0, "status_code": code}
    except Exception as e:
        return {"ok": False, "error": str(e)[:300]}


def collect(targets: list[dict[str, Any]] | None = None, timeout: int = 25) -> dict[str, Any]:
    targets = targets or DEFAULT_TARGETS
    proxy = _tor_socks()
    items = []
    for t in targets:
        name = t.get("name") or t.get("url")
        url = t.get("url")
        if not url:
            continue
        item: dict[str, Any] = {"name": name, "url": url}
        if not proxy:
            item["result"] = {
                "ok": False,
                "error": "Tor SOCKS proxy not available (expected 127.0.0.1:9050/9150)",
            }
        else:
            # try requests (supports socks if pysocks installed), fallback curl
            res = _check_with_requests(url, proxy, timeout=timeout)
            if not res.get("ok") and "Missing dependencies for SOCKS support" in str(
                res.get("error")
            ):
                res = _check_with_curl(url, proxy, timeout=timeout)
                res["method"] = "curl"
            else:
                res["method"] = "requests"
            res["proxy"] = proxy
            item["result"] = res
        items.append(item)

    ok = sum(1 for i in items if i.get("result", {}).get("ok"))
    return {
        "source": "onion_tor",
        "ok": proxy is not None,
        "proxy": proxy,
        "count": len(items),
        "reachable": ok,
        "unreachable": len(items) - ok,
        "items": items,
        "note": "Comparacao de alcance na rede Tor via SOCKS local; alvos devem ser autorizados/relevantes.",
    }
