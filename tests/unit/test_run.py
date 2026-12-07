from __future__ import annotations

import json
from pathlib import Path

from osintclaw import run


class DummyCfg:
    def __init__(self, out_json: Path, out_md: Path, pub: Path):
        self.raw = {"darkweb": {"enabled": True}}
        self._workspace = {"name": "w", "owner": "o", "authorized_domains": ["denck.pro"]}
        self._sources = {"dns_inventory": True, "darkweb_cyber": True}
        self._telegram = {"enabled": False}
        self._report = {
            "output_json": str(out_json),
            "output_md": str(out_md),
            "publish_copy_json": str(pub),
        }

    @property
    def workspace(self):
        return self._workspace

    @property
    def sources(self):
        return self._sources

    @property
    def telegram(self):
        return self._telegram

    @property
    def report(self):
        return self._report


def test_main_generates_private_and_public_reports(monkeypatch, tmp_path: Path) -> None:
    out_json = tmp_path / "reports/latest.json"
    out_md = tmp_path / "reports/latest.md"
    pub = tmp_path / "public/latest.json"
    cfg = DummyCfg(out_json, out_md, pub)

    monkeypatch.setattr(run, "load_config", lambda _: cfg)
    monkeypatch.setattr(
        run,
        "collect_dns",
        lambda domains: {
            "source": "dns_inventory",
            "count": 1,
            "items": [{"domain": domains[0], "addresses": ["1.2.3.4"]}],
        },
    )
    monkeypatch.setattr(
        run,
        "PlannerAgent",
        lambda: type(
            "P",
            (),
            {
                "run": lambda self, ctx: {
                    "agent": "planner",
                    "selected_sources": ["dns_inventory", "darkweb_cyber"],
                    "authorized_domains": ["example.com"],
                }
            },
        )(),
    )
    monkeypatch.setattr(
        run,
        "DarkWebAgent",
        lambda: type(
            "D",
            (),
            {
                "run": lambda self, ctx: {
                    "source": "darkweb_cyber",
                    "ok": True,
                    "count": 1,
                    "total_available": 1,
                    "items": [{"group": "g", "victim": "ACME"}],
                    "groups": [["g", 1]],
                }
            },
        )(),
    )
    monkeypatch.setattr(
        run,
        "summarize",
        lambda results: {
            "highlights": [
                {"type": "dns", "severity": "info", "title": "t", "detail": "denck.pro"}
            ],
            "counts": {"domains": 1, "telegram_chats": 0, "darkweb_victims": 1},
        },
    )

    monkeypatch.setattr("sys.argv", ["osintclaw", "--config", "x.yaml"])
    rc = run.main()
    assert rc == 0

    private = json.loads(out_json.read_text(encoding="utf-8"))
    public = json.loads(pub.read_text(encoding="utf-8"))

    assert private["workspace"]["authorized_domains"] == ["denck.pro"]
    assert "dns_inventory" in private["results"]

    assert "workspace" in public
    assert "authorized_domains" not in public["workspace"]
    assert "dns_inventory" not in public["results"]
    assert "domains" not in public["summary"]["counts"]
    assert "telegram_chats" not in public["summary"]["counts"]
    # redaction should not leak authorized domain
    assert "denck.pro" not in json.dumps(public)
    assert out_md.exists()
