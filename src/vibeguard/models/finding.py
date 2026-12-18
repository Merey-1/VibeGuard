
"""Canonical finding models used throughout VibeGuard."""

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator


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
    start_line: int | None = Field(default=None, ge=1)
    end_line: int | None = Field(default=None, ge=1)
    snippet: str | None = None

    @model_validator(mode="after")
    def validate_line_range(self) -> "Location":
        if self.end_line is not None and self.start_line is None:
            raise ValueError("end_line cannot be set without start_line.")
        if (
            self.start_line is not None
            and self.end_line is not None
            and self.end_line < self.start_line
        ):
            raise ValueError(
                "end_line must be greater than or equal to start_line."
            )
        return self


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
