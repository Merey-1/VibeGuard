
"""Canonical finding models used throughout VibeGuard."""

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class Severity(StrEnum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"


class Category(StrEnum):
    SECRET = "SECRET"
    SAST = "SAST"
    DEPENDENCY = "DEPENDENCY"


class Location(BaseModel):
    model_config = ConfigDict(extra="forbid")

    file_path: str
    start_line: int | None = None
    end_line: int | None = None
    snippet: str | None = None


class ScannerSource(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scanner: str
    rule_id: str | None = None
    message: str | None = None


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    title: str
    description: str | None = None
    category: Category
    severity: Severity
    risk_score: int = Field(ge=0, le=100)
    risk_rationale: list[str] = Field(default_factory=list)
    location: Location
    sources: list[ScannerSource] = Field(default_factory=list)
    cwe: list[str] = Field(default_factory=list)
    cve: str | None = None
    package_name: str | None = None
    package_version: str | None = None
    is_placeholder: bool = False
    metadata: dict[str, Any] = Field(default_factory=dict)
