
"""Configuration loading and validation for VibeGuard."""

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

SUPPORTED_SCANNERS: tuple[str, ...] = ("gitleaks", "semgrep", "osv")
VALID_FAIL_ON_LEVELS: tuple[str, ...] = ("critical", "high", "medium", "low")


def normalize_fail_on(value: str) -> str:
    """Normalize and validate a fail-on severity threshold."""
    normalized = value.strip().lower()
    if normalized not in VALID_FAIL_ON_LEVELS:
        raise ValueError("fail-on must be critical, high, medium, or low.")
    return normalized


def normalize_scanners(scanners: list[str]) -> list[str]:
    """Normalize, deduplicate (preserving order), and validate scanner names."""
    normalized_scanners: list[str] = []

    for raw_name in scanners:
        name = raw_name.strip().lower()
        if not name:
            raise ValueError("Scanner names cannot be empty.")
        if name not in SUPPORTED_SCANNERS:
            supported = ", ".join(SUPPORTED_SCANNERS)
            raise ValueError(
                f"Unsupported scanner '{name}'. Supported scanners: {supported}."
            )
        if name not in normalized_scanners:
            normalized_scanners.append(name)

    if not normalized_scanners:
        raise ValueError("At least one scanner must be selected.")

    return normalized_scanners


class ScanConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scanners: list[str] = Field(
        default_factory=lambda: list(SUPPORTED_SCANNERS)
    )
    fail_on: str = "high"
    offline: bool = False
    exclude: list[str] = Field(default_factory=list)
    max_file_size: int = Field(default=1_000_000, gt=0)

    @field_validator("scanners")
    @classmethod
    def validate_scanners(cls, value: list[str]) -> list[str]:
        return normalize_scanners(value)

    @field_validator("fail_on")
    @classmethod
    def validate_fail_on(cls, value: str) -> str:
        return normalize_fail_on(value)

    @field_validator("max_file_size", mode="before")
    @classmethod
    def reject_bool_max_file_size(cls, value: Any) -> Any:
        if isinstance(value, bool):
            raise ValueError("max_file_size must be an integer, not a boolean.")
        return value


def load_config(config_path: Path | None = None) -> ScanConfig:
    """Load configuration from YAML, or return defaults."""
    if config_path is None:
        return ScanConfig()

    if not config_path.exists():
        raise FileNotFoundError(f"Configuration file not found: {config_path}")

    if not config_path.is_file():
        raise ValueError(f"Configuration path must be a file: {config_path}")

    try:
        with config_path.open("r", encoding="utf-8") as file:
            raw_content = file.read()
    except UnicodeDecodeError as exc:
        raise ValueError(
            f"Configuration file is not valid UTF-8 ({config_path}): {exc}"
        ) from exc
    except OSError as exc:
        raise ValueError(
            f"Unable to read configuration file ({config_path}): {exc}"
        ) from exc

    try:
        data: Any = yaml.safe_load(raw_content)
    except yaml.YAMLError as exc:
        raise ValueError(f"Invalid YAML configuration: {exc}") from exc

    if data is None:
        data = {}

    if not isinstance(data, dict):
        raise ValueError("Configuration YAML must contain a mapping/object.")

    try:
        return ScanConfig.model_validate(data)
    except ValidationError as exc:
        raise ValueError(f"Invalid configuration values: {exc}") from exc
