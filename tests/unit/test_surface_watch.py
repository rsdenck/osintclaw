from __future__ import annotations

from osintclaw.collectors import surface_watch


class FakeResponse:
    def __init__(self, status_code=200, headers=None, url="https://example.com/"):
        self.status_code = status_code
        self.headers = headers or {}
        self.url = url


def test_surface_watch_collects_headers(monkeypatch) -> None:
    monkeypatch.setattr(
        surface_watch.requests,
        "get",
        lambda *a, **k: FakeResponse(200, {"server": "nginx"}, "https://example.com/"),
    )
    monkeypatch.setattr(surface_watch, "_tls_days_left", lambda *a, **k: 120)
    out = surface_watch.collect(
        targets=[{"name": "Example", "url": "https://example.com", "sector": "test"}], timeout=1
    )
    assert out["ok"] is True
    assert out["count"] == 1
    item = out["items"][0]
    assert item["status_code"] == 200
    assert item["tls_days_left"] == 120
    assert any(f["type"] == "header_missing" for f in item["findings"])


def test_surface_watch_handles_error(monkeypatch) -> None:
    def boom(*a, **k):
        raise RuntimeError("dns fail")

    monkeypatch.setattr(surface_watch.requests, "get", boom)
    monkeypatch.setattr(surface_watch, "_tls_days_left", lambda *a, **k: None)
    out = surface_watch.collect(
        targets=[{"name": "Example", "url": "https://example.com", "sector": "test"}], timeout=1
    )
    assert out["ok"] is True
    assert out["items"][0]["ok"] is False
