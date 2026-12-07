from __future__ import annotations

from types import SimpleNamespace

from osintclaw.agents.base import Agent, AgentContext
from osintclaw.agents.darkweb import DarkWebAgent
from osintclaw.agents.planner import PlannerAgent


def test_planner_selects_enabled_sources() -> None:
    cfg = SimpleNamespace(
        sources={"a": True, "b": False, "c": True},
        workspace={"authorized_domains": ["example.com"]},
    )
    out = PlannerAgent().run(AgentContext(config=cfg))
    assert out["agent"] == "planner"
    assert out["selected_sources"] == ["a", "c"]
    assert out["authorized_domains"] == ["example.com"]


def test_darkweb_agent_disabled() -> None:
    cfg = SimpleNamespace(raw={"darkweb": {"enabled": False}})
    out = DarkWebAgent().run(AgentContext(config=cfg))
    assert out["source"] == "darkweb_cyber"
    assert out["ok"] is False


def test_darkweb_agent_calls_collector(monkeypatch) -> None:
    captured = {}

    def fake_collect(**kwargs):
        captured.update(kwargs)
        return {"source": "darkweb_cyber", "ok": True, "count": 0, "items": []}

    monkeypatch.setattr("osintclaw.agents.darkweb.collect_darkweb", fake_collect)
    cfg = SimpleNamespace(
        raw={"darkweb": {"enabled": True, "limit": 5, "timeout": 9, "keywords": ["x"]}}
    )
    out = DarkWebAgent().run(AgentContext(config=cfg))
    assert captured == {"limit": 5, "timeout": 9, "keywords": ["x"]}
    assert out["agent"] == "darkweb"


def test_agent_base_contract() -> None:
    try:
        Agent(name="x", role="y").run(AgentContext(config=SimpleNamespace()))
    except NotImplementedError:
        return
    raise AssertionError("expected NotImplementedError")
