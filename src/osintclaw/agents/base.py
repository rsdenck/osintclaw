from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class AgentContext:
    config: Any
    results: dict[str, Any] = field(default_factory=dict)


@dataclass
class Agent:
    name: str
    role: str

    def run(self, context: AgentContext) -> dict[str, Any]:
        raise NotImplementedError
