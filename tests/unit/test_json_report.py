from __future__ import annotations

from pathlib import Path

from osintclaw.reporters.json_report import now_iso, write_report


def test_write_report_creates_parent(tmp_path: Path) -> None:
    out = tmp_path / "a" / "b" / "report.json"
    p = write_report(out, {"ok": True})
    assert p.exists()
    assert '"ok": true' in p.read_text(encoding="utf-8").lower()


def test_now_iso_format() -> None:
    v = now_iso()
    assert "T" in v
    assert v.endswith("+00:00") or v.endswith("Z")
