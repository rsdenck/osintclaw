from __future__ import annotations

import json
from pathlib import Path

from osintclaw.reporters.json_report import write_report


def test_public_payload_shape_contract(tmp_path: Path) -> None:
    # Contract test for frontend-safe fields.
    payload = {
        "name": "osintclaw",
        "summary": {"counts": {"cve_recent": 1}, "highlights": []},
        "results": {"nvd_recent": {"ok": True, "count": 1, "items": []}},
        "notes": ["safe"],
    }
    p = write_report(tmp_path / "public.json", payload)
    data = json.loads(p.read_text(encoding="utf-8"))
    forbidden = {"authorized_domains", "telegram_readonly", "dns_inventory"}
    assert forbidden.isdisjoint(set(data.keys()))
    assert forbidden.isdisjoint(set(data.get("results", {}).keys()))
