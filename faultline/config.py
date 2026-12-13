"""Configuration loading for faultline (~/.faultline/config.toml)."""

from __future__ import annotations

import os
import tomllib
from pathlib import Path
from typing import Optional
from pydantic import AliasChoices, BaseModel, ConfigDict, Field


class LlmConfig(BaseModel):
    model_config = ConfigDict(extra="ignore")

    base_url: str = "http://127.0.0.1:8080/v1"
    model: str = "gpt-4o"
    fast_model: str = ""
    api_key: str = ""
    context_window: int = 131_072
    max_output_tokens: int = 16_384
    temperature: float = 0.2
    timeout_secs: int = 600
    headers: dict[str, str] = Field(default_factory=dict)

    def fast_or_primary(self) -> str:
        return self.fast_model.strip() or self.model


class AuditConfig(BaseModel):
    model_config = ConfigDict(extra="ignore")

    concurrency: int = 4
    max_tokens: int = 0
    include_tests: bool = False
    min_severity: str = "low"

    slice_depth: int = 5
    max_sinks_per_dossier: int = 8
    max_sink_dossiers: int = 50
    dossier_max_tokens: int = 18_000

    enable_invariants: bool = True
    max_invariants: int = 20

    enable_courtroom: bool = True
    courtroom_low: bool = False
    verify_turns: int = 10
    hunt_turns: int = 12

    variant_cap: int = 6
    enable_chaining: bool = True
    enable_osv: bool = True
    offline: bool = False
    max_blindspot_files: int = 18
    max_lifecycle_files: int = 9
    enable_route_peer_audit: bool = True
    enable_config_audit: bool = True


class Config(BaseModel):
    model_config = ConfigDict(extra="ignore")

    llm: LlmConfig = Field(default_factory=LlmConfig)
    audit: AuditConfig = Field(
        default_factory=AuditConfig,
        validation_alias=AliasChoices("audit", "review"),
    )


def default_config_path() -> Path:
    return Path.home() / ".faultline" / "config.toml"


def default_output_root() -> Path:
    return Path.home() / "faultline-output"


def write_example_config(path: Path) -> bool:
    if path.exists():
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    example = Path(__file__).resolve().parent.parent / "config.example.toml"
    if example.exists():
        path.write_text(example.read_text(encoding="utf-8"), encoding="utf-8")
    else:
        path.write_text("[llm]\nbase_url = \"http://127.0.0.1:8080/v1\"\nmodel = \"gpt-4o\"\n", encoding="utf-8")
    return True


def load_config(path: Optional[Path] = None) -> tuple[Config, Optional[Path]]:
    if path is not None:
        cfg_path: Optional[Path] = path
    else:
        default_cfg = default_config_path()
        cfg_path = default_cfg if default_cfg.exists() else None

    if cfg_path is not None and cfg_path.exists():
        raw = tomllib.loads(cfg_path.read_text(encoding="utf-8"))
        cfg = Config.model_validate(raw)
    else:
        cfg = Config()

    # Environment overrides
    if v := os.environ.get("FAULTLINE_BASE_URL", "").strip():
        cfg.llm.base_url = v
    if v := os.environ.get("FAULTLINE_MODEL", "").strip():
        cfg.llm.model = v
    if v := os.environ.get("FAULTLINE_FAST_MODEL", "").strip():
        cfg.llm.fast_model = v
    if not cfg.llm.api_key.strip():
        for env_key in ("FAULTLINE_API_KEY", "OPENAI_API_KEY"):
            if v := os.environ.get(env_key, "").strip():
                cfg.llm.api_key = v
                break

    cfg.audit.concurrency = max(1, cfg.audit.concurrency)
    return cfg, cfg_path
