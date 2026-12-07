from __future__ import annotations

import json
import shutil
import subprocess
from typing import Any


def _run(cmd: list[str], timeout: int = 30) -> tuple[int, str, str]:
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout, p.stderr


def collect(
    tg_bin: str = "tg",
    max_chats: int = 30,
    max_messages_per_chat: int = 30,
    include_only: list[str] | None = None,
) -> dict[str, Any]:
    tg = shutil.which(tg_bin) or tg_bin
    if not shutil.which(tg) and tg == tg_bin:
        return {
            "source": "telegram_readonly",
            "ok": False,
            "error": f"tg binary not found: {tg_bin}",
            "items": [],
        }

    rc, out, err = _run([tg, "chats", "list", "--limit", str(max_chats)], timeout=30)
    if rc != 0:
        return {
            "source": "telegram_readonly",
            "ok": False,
            "error": (err or out).strip()[:500],
            "items": [],
        }

    chats: list[dict[str, Any]] = []
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        # try json line, fallback plain
        item: dict[str, Any]
        try:
            item = json.loads(line)
        except Exception:
            item = {"raw": line}
        chats.append(item)

    allow = [x.lower() for x in (include_only or []) if x]
    if not allow:
        return {
            "source": "telegram_readonly",
            "ok": True,
            "count": 0,
            "items": [],
            "note": "no explicit threat channels configured; all-chat collection disabled",
        }

    # only explicit threat channels/groups; no personal or course chats
    filtered = []
    for c in chats:
        hay = " ".join(str(c.get(k) or "") for k in ("title", "name", "username", "raw")).lower()
        if any(token in hay for token in allow):
            filtered.append(c)

    # best-effort enrichment: read-only metadata only (no message bodies published)
    enriched = []
    for c in filtered[:max_chats]:
        chat_id = c.get("id") or c.get("chat_id") or c.get("peer_id")
        msg_count = 0
        if chat_id:
            rc2, out2, _ = _run(
                [tg, "history", str(chat_id), "--limit", str(max_messages_per_chat)], timeout=30
            )
            if rc2 == 0:
                msg_count = len([ln for ln in out2.splitlines() if ln.strip()])
        safe = {
            "id": chat_id,
            "title": c.get("title")
            or c.get("name")
            or c.get("username")
            or (c.get("raw")[:60] if isinstance(c.get("raw"), str) else None),
            "username": c.get("username"),
            "type": c.get("type"),
            "messages_sampled": msg_count,
        }
        enriched.append(safe)
    return {
        "source": "telegram_readonly",
        "ok": True,
        "count": len(enriched),
        "items": enriched,
        "note": "read-only; no messages sent; bodies omitted",
    }
