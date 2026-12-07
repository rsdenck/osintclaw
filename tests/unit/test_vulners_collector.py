from __future__ import annotations

from osintclaw.collectors import vulners_intel


class FakeResponse:
    def __init__(self, payload, status_code=200):
        self._payload = payload
        self.status_code = status_code

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError("http")

    def json(self):
        return self._payload


def test_collect_requires_key() -> None:
    out = vulners_intel.collect(api_key="")
    assert out["ok"] is False
    assert out["count"] == 0


def test_collect_normalizes(monkeypatch) -> None:
    payload = {
        "result": "OK",
        "data": {
            "search": [
                {
                    "_source": {
                        "id": "CVE-2026-9999",
                        "type": "cve",
                        "title": "Test",
                        "cvss": {"score": 9.8, "severity": "CRITICAL"},
                        "epss": [{"epss": 0.9}],
                        "published": "2026-12-01",
                    }
                }
            ]
        },
    }
    monkeypatch.setattr(vulners_intel.requests, "post", lambda *a, **k: FakeResponse(payload))
    out = vulners_intel.collect(api_key="secret", queries=["q"], limit=5)
    assert out["ok"] is True
    assert out["count"] == 1
    assert out["items"][0]["id"] == "CVE-2026-9999"
    assert out["items"][0]["epss"] == 0.9
