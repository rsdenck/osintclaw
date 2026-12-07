from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


def _expand(value: Any) -> Any:
    if isinstance(value, str):
        return os.path.expandvars(value)
    if isinstance(value, list):
        return [_expand(v) for v in value]
    if isinstance(value, dict):
        return {k: _expand(v) for k, v in value.items()}
    return value


@dataclass
class NvidiaConfig:
    base_url: str = "https://integrate.api.nvidia.com/v1"
    model: str = "nvidia/llama-3.1-nemotron-70b-instruct"
    api_keys: list[str] = field(default_factory=list)


@dataclass
class VulnersConfig:
    enabled: bool = False
    api_key: str = ""
    base_url: str = "https://vulners.com/api/v3"
    queries: list[str] = field(default_factory=list)
    limit: int = 10
    timeout: int = 20


@dataclass
class Config:
    raw: dict[str, Any]
    path: Path

    @property
    def workspace(self) -> dict[str, Any]:
        return self.raw.get("workspace", {})

    @property
    def nvidia(self) -> NvidiaConfig:
        n = self.raw.get("nvidia", {})
        keys = [k for k in n.get("api_keys", []) if k and not k.startswith("${")]
        # env fallback
        for env in ("NVIDIA_API_KEY_1", "NVIDIA_API_KEY_2", "NVIDIA_API_KEY_3", "NV_API_KEY"):
            v = os.environ.get(env)
            if v and v not in keys:
                keys.append(v)
        return NvidiaConfig(
            base_url=n.get("base_url", "https://integrate.api.nvidia.com/v1"),
            model=n.get("model", "nvidia/llama-3.1-nemotron-70b-instruct"),
            api_keys=keys,
        )

    @property
    def vulners(self) -> VulnersConfig:
        v = self.raw.get("vulners", {})
        key = str(v.get("api_key") or "").strip()
        if not key or key.startswith("${"):
            key = os.environ.get("VULNERS_API_KEY", "")
        queries = v.get("queries") or [
            "type:cve AND (cvss.score:[9 TO 10] OR epss.score:[0.5 TO 1])",
            "type:cve AND bulletinFamily:exploit order:published",
        ]
        return VulnersConfig(
            enabled=bool(v.get("enabled", False)),
            api_key=key,
            base_url=str(v.get("base_url", "https://vulners.com/api/v3")),
            queries=[str(q) for q in queries if str(q).strip()],
            limit=int(v.get("limit", 10)),
            timeout=int(v.get("timeout", 20)),
        )

    @property
    def sources(self) -> dict[str, Any]:
        return self.raw.get("sources", {})

    @property
    def telegram(self) -> dict[str, Any]:
        return self.raw.get("telegram", {})

    @property
    def report(self) -> dict[str, Any]:
        return self.raw.get("report", {})


def load_config(path: str | Path) -> Config:
    p = Path(path)
    data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    data = _expand(data)
    return Config(raw=data, path=p)
