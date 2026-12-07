from __future__ import annotations

from osintclaw.collectors import cisa_kev, darkweb_cyber, myrecon, nvd_recent


class FakeResponse:
    def __init__(self, payload, status_code=200):
        self._payload = payload
        self.status_code = status_code

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"http {self.status_code}")

    def json(self):
        return self._payload


def test_cisa_kev_success(monkeypatch) -> None:
    payload = {
        "catalogVersion": "1",
        "vulnerabilities": [
            {"cveID": "CVE-2026-0002", "dateAdded": "2026-01-02"},
            {"cveID": "CVE-2026-0001", "dateAdded": "2026-01-01"},
        ],
    }
    monkeypatch.setattr(cisa_kev.requests, "get", lambda *a, **k: FakeResponse(payload))
    out = cisa_kev.collect(limit=1)
    assert out["ok"] is True
    assert out["count"] == 1
    assert out["items"][0]["cveID"] == "CVE-2026-0002"


def test_cisa_kev_error(monkeypatch) -> None:
    def boom(*a, **k):
        raise TimeoutError("timeout")

    monkeypatch.setattr(cisa_kev.requests, "get", boom)
    out = cisa_kev.collect()
    assert out["ok"] is False
    assert out["items"] == []


def test_myrecon_success_list(monkeypatch) -> None:
    monkeypatch.setattr(myrecon.requests, "get", lambda *a, **k: FakeResponse([{"a": 1}, {"a": 2}]))
    out = myrecon.collect(limit=1)
    assert out["ok"] is True
    assert out["count"] == 1


def test_myrecon_invalid_response(monkeypatch) -> None:
    monkeypatch.setattr(myrecon.requests, "get", lambda *a, **k: FakeResponse({"no": "items"}))
    out = myrecon.collect()
    assert out["ok"] is True
    assert out["items"] == []


def test_darkweb_sanitizes_fields(monkeypatch) -> None:
    payload = [
        {
            "group": "g1",
            "victim": "ACME",
            "country": "BR",
            "activity": "Tech",
            "attackdate": "2026-01-01",
            "claim_url": "http://evil.onion/claim",
            "description": "secret dump",
            "url": "http://evil.onion",
        }
    ]
    monkeypatch.setattr(darkweb_cyber.requests, "get", lambda *a, **k: FakeResponse(payload))
    out = darkweb_cyber.collect(limit=10)
    assert out["ok"] is True
    item = out["items"][0]
    assert "claim_url" not in item
    assert "description" not in item
    assert "url" not in item
    assert item["victim"] == "ACME"


def test_darkweb_error(monkeypatch) -> None:
    monkeypatch.setattr(
        darkweb_cyber.requests, "get", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom"))
    )
    out = darkweb_cyber.collect()
    assert out["ok"] is False


def test_nvd_collect_filters_and_shapes(monkeypatch) -> None:
    payload = {
        "totalResults": 99,
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2026-1111",
                    "published": "2026-12-01T00:00:00",
                    "vulnStatus": "Analyzed",
                    "descriptions": [{"lang": "en", "value": "Microsoft Windows issue"}],
                    "metrics": {
                        "cvssMetricV31": [{"cvssData": {"baseSeverity": "HIGH", "baseScore": 8.1}}]
                    },
                    "configurations": [
                        {
                            "nodes": [
                                {
                                    "cpeMatch": [
                                        {"criteria": "cpe:2.3:o:microsoft:windows:11:*:*:*:*:*:*:*"}
                                    ]
                                }
                            ]
                        }
                    ],
                }
            },
            {
                "cve": {
                    "id": "CVE-2026-2222",
                    "published": "2026-12-02T00:00:00",
                    "vulnStatus": "Analyzed",
                    "descriptions": [{"lang": "en", "value": "Something else"}],
                    "metrics": {},
                }
            },
        ],
    }
    monkeypatch.setattr(nvd_recent.requests, "get", lambda *a, **k: FakeResponse(payload))
    out = nvd_recent.collect(days=7, limit=10, watchlist=["microsoft", "windows"])
    assert out["ok"] is True
    assert out["matched"] == 1
    assert out["items"][0]["id"] == "CVE-2026-1111"
    assert out["items"][0]["severity"] == "HIGH"
