from __future__ import annotations

import json
from pathlib import Path

import pytest


@pytest.fixture
def sample_config_dict() -> dict:
    return {
        "workspace": {
            "name": "osintclaw-test",
            "owner": "tester",
            "authorized_domains": ["example.com"],
        },
        "sources": {
            "dns_inventory": True,
            "myrecon": False,
            "cisa_kev": False,
            "nvd_recent": False,
            "surface_watch": False,
            "telegram_readonly": False,
            "tor_onion": False,
            "zeronet": False,
            "darkweb_cyber": False,
        },
        "report": {"output_json": "reports/latest.json", "output_md": "reports/latest.md"},
    }


@pytest.fixture
def config_file(tmp_path: Path, sample_config_dict: dict) -> Path:
    p = tmp_path / "config.yaml"
    p.write_text(json.dumps(sample_config_dict), encoding="utf-8")
    return p
