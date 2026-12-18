
"""Models describing the result of a VibeGuard scan."""

from enum import StrEnum

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    model_validator,
)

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
    started_at: AwareDatetime
    completed_at: AwareDatetime | None = None
    findings: list[Finding] = Field(default_factory=list)
    severity_summary: SeveritySummary = Field(default_factory=SeveritySummary)
    scanner_statuses: dict[str, ScannerStatus] = Field(default_factory=dict)
    errors: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def validate_scan_result(self) -> "ScanResult":
        if self.completed_at is not None and self.completed_at < self.started_at:
            raise ValueError("completed_at cannot be earlier than started_at.")

        counts = {
            Severity.CRITICAL: 0,
            Severity.HIGH: 0,
            Severity.MEDIUM: 0,
            Severity.LOW: 0,
        }
        for finding in self.findings:
            counts[finding.severity] += 1

        expected_summary = SeveritySummary(
            critical=counts[Severity.CRITICAL],
            high=counts[Severity.HIGH],
            medium=counts[Severity.MEDIUM],
            low=counts[Severity.LOW],
        )

        if "severity_summary" not in self.model_fields_set:
            self.severity_summary = expected_summary
        elif self.severity_summary != expected_summary:
            raise ValueError(
                "severity_summary does not match finding counts: "
                f"expected {expected_summary.model_dump()}, "
                f"got {self.severity_summary.model_dump()}."
            )

        return self
