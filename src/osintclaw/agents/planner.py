from __future__ import annotations

from typing import Any

from .base import Agent, AgentContext


class PlannerAgent(Agent):
    def __init__(self) -> None:
        super().__init__(name="planner", role="select authorized sources and execution order")

    def run(self, context: AgentContext) -> dict[str, Any]:
        sources = context.config.sources
        selected = [name for name, enabled in sources.items() if enabled]
        return {
            "agent": self.name,
            "mode": "supervised",
            "selected_sources": selected,
            "authorized_domains": context.config.workspace.get("authorized_domains", []),
        }
