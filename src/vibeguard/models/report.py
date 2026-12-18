
"""Models describing the result of a VibeGuard scan."""

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

from vibeguard.models.finding import Finding, Severity


class ScannerStatus(StrEnum):
    SUCCESS = "success"
    FAILED = "failed"
    SKIPPED = "skipped"


class SeveritySummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    critical: int = Field(default=0, ge=0)
    high: int = Field(default=0, ge=0)
    medium: int = Field(default=0, ge=0)
    low: int = Field(default=0, ge=0)


class ScanResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_path: str
    started_at: str
    completed_at: str | None = None
    findings: list[Finding] = Field(default_factory=list)
    severity_summary: SeveritySummary = Field(default_factory=SeveritySummary)
    scanner_statuses: dict[str, ScannerStatus] = Field(default_factory=dict)
    errors: list[str] = Field(default_factory=list)
