from __future__ import annotations

from typing import Any

from .base import Agent, AgentContext
from ..collectors.darkweb_cyber import collect as collect_darkweb


class DarkWebAgent(Agent):
    def __init__(self) -> None:
        super().__init__(name="darkweb", role="monitor public cyber leak-site intelligence from dark and deep web sources")

    def run(self, context: AgentContext) -> dict[str, Any]:
        cfg = context.config.raw.get("darkweb", {})
        if not cfg.get("enabled", True):
            return {"source": "darkweb_cyber", "ok": False, "count": 0, "items": [], "note": "disabled"}
        result = collect_darkweb(
            limit=int(cfg.get("limit", 20)),
            timeout=int(cfg.get("timeout", 20)),
            keywords=cfg.get("keywords") or [],
        )
        result["agent"] = self.name
        return result
