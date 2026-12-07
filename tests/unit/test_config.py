from __future__ import annotations

from pathlib import Path

from osintclaw.config import load_config


def test_load_config_expands_env(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("OSINTCLAW_TOKEN", "secret-value")
    p = tmp_path / "c.yaml"
    p.write_text("workspace:\n  name: ${OSINTCLAW_TOKEN}\n", encoding="utf-8")
    cfg = load_config(p)
    assert cfg.workspace["name"] == "secret-value"


def test_load_config_missing_file_raises(tmp_path: Path) -> None:
    try:
        load_config(tmp_path / "missing.yaml")
    except FileNotFoundError:
        return
    raise AssertionError("expected FileNotFoundError")


def test_nvidia_env_fallback(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("NVIDIA_API_KEY_1", "k1")
    p = tmp_path / "c.yaml"
    p.write_text("nvidia:\n  api_keys: []\n", encoding="utf-8")
    cfg = load_config(p)
    assert "k1" in cfg.nvidia.api_keys
