
"""Configuration loading and validation for VibeGuard."""

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError


class ScanConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scanners: list[str] = Field(
        default_factory=lambda: ["gitleaks", "semgrep", "osv"]
    )
    fail_on: str = "high"
    offline: bool = False
    exclude: list[str] = Field(default_factory=list)
    max_file_size: int = Field(default=1_000_000, gt=0)


def load_config(config_path: Path | None = None) -> ScanConfig:
    """Load configuration from YAML, or return defaults."""
    if config_path is None:
        return ScanConfig()

    if not config_path.exists():
        raise FileNotFoundError(f"Configuration file not found: {config_path}")

    try:
        with config_path.open("r", encoding="utf-8") as file:
            data: Any = yaml.safe_load(file)

        if data is None:
            data = {}

        if not isinstance(data, dict):
            raise ValueError("Configuration YAML must contain a mapping/object.")

        return ScanConfig.model_validate(data)

    except yaml.YAMLError as exc:
        raise ValueError(f"Invalid YAML configuration: {exc}") from exc
    except ValidationError as exc:
        raise ValueError(f"Invalid configuration values: {exc}") from exc
