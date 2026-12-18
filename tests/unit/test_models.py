
"""Tests for VibeGuard canonical data models."""

from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from vibeguard.models import (
    Category,
    Finding,
    Location,
    ScanResult,
    ScannerSource,
    ScannerStatus,
    Severity,
    SeveritySummary,
)


def _make_finding(finding_id: str, severity: Severity) -> Finding:
    return Finding(
        id=finding_id,
        title=f"Finding {finding_id}",
        category=Category.SAST,
        severity=severity,
        risk_score=50,
        location=Location(file_path="app.py", start_line=1),
    )


def test_severity_enum_values():
    assert Severity.CRITICAL == "Critical"
    assert Severity.HIGH == "High"
    assert Severity.MEDIUM == "Medium"
    assert Severity.LOW == "Low"


def test_category_enum_values():
    assert Category.SECRET == "SECRET"
    assert Category.SAST == "SAST"
    assert Category.DEPENDENCY == "DEPENDENCY"


def test_location_creation():
    location = Location(
        file_path="src/app.py",
        start_line=10,
        end_line=12,
    )

    assert location.file_path == "src/app.py"
    assert location.start_line == 10
    assert location.end_line == 12


def test_scanner_source_creation():
    source = ScannerSource(
        scanner="gitleaks",
        rule_id="generic-api-key",
    )

    assert source.scanner == "gitleaks"
    assert source.rule_id == "generic-api-key"


def test_finding_creation():
    finding = Finding(
        id="VG-001",
        title="Potential hardcoded secret",
        category=Category.SECRET,
        severity=Severity.HIGH,
        risk_score=75,
        location=Location(
            file_path="config.py",
            start_line=5,
        ),
        sources=[
            ScannerSource(
                scanner="gitleaks",
                rule_id="generic-api-key",
            )
        ],
    )

    assert finding.id == "VG-001"
    assert finding.category == Category.SECRET
    assert finding.severity == Severity.HIGH
    assert finding.risk_score == 75
    assert len(finding.sources) == 1


def test_finding_rejects_invalid_risk_score():
    with pytest.raises(ValidationError):
        Finding(
            id="VG-002",
            title="Invalid finding",
            category=Category.SAST,
            severity=Severity.LOW,
            risk_score=150,
            location=Location(file_path="app.py"),
        )


def test_finding_rejects_unknown_fields():
    with pytest.raises(ValidationError):
        Finding(
            id="VG-003",
            title="Unknown field test",
            category=Category.SAST,
            severity=Severity.LOW,
            risk_score=20,
            location=Location(file_path="app.py"),
            unknown_field="not allowed",
        )


@pytest.mark.parametrize(
    ("start_line", "end_line"),
    [
        (None, None),
        (1, None),
        (5, 5),
        (1, 10),
    ],
)
def test_location_accepts_valid_line_ranges(start_line, end_line):
    location = Location(
        file_path="src/app.py",
        start_line=start_line,
        end_line=end_line,
    )

    assert location.start_line == start_line
    assert location.end_line == end_line


@pytest.mark.parametrize(
    ("start_line", "end_line"),
    [
        (0, None),
        (-1, None),
        (1, 0),
        (1, -2),
        (None, 5),
        (10, 9),
    ],
)
def test_location_rejects_invalid_line_numbers(start_line, end_line):
    with pytest.raises(ValidationError):
        Location(
            file_path="src/app.py",
            start_line=start_line,
            end_line=end_line,
        )


def test_scan_result_accepts_timezone_aware_timestamps():
    started = datetime(2026, 12, 18, 17, 0, tzinfo=timezone.utc)
    completed = datetime(2026, 12, 18, 22, 5, tzinfo=timezone(timedelta(hours=5)))

    result = ScanResult(
        target_path="/repo",
        started_at=started,
        completed_at=completed,
        scanner_statuses={"gitleaks": ScannerStatus.SUCCESS},
    )

    assert result.started_at == started
    assert result.completed_at == completed


def test_scan_result_accepts_equal_aware_iso_timestamps():
    result = ScanResult(
        target_path="/repo",
        started_at="2026-12-18T17:00:00Z",
        completed_at="2026-12-18T17:00:00+00:00",
    )

    assert result.started_at == result.completed_at


@pytest.mark.parametrize(
    ("started_at", "completed_at"),
    [
        (datetime(2026, 12, 18, 17, 0), None),
        ("2026-12-18T17:00:00", None),
        (
            datetime(2026, 12, 18, 17, 0, tzinfo=timezone.utc),
            datetime(2026, 12, 18, 18, 0),
        ),
        (
            "2026-12-18T17:00:00Z",
            "2026-12-18T18:00:00",
        ),
    ],
)
def test_scan_result_rejects_naive_timestamps(started_at, completed_at):
    with pytest.raises(ValidationError):
        ScanResult(
            target_path="/repo",
            started_at=started_at,
            completed_at=completed_at,
        )


@pytest.mark.parametrize(
    ("started_at", "completed_at"),
    [
        (
            datetime(2026, 12, 18, 18, 0, tzinfo=timezone.utc),
            datetime(2026, 12, 18, 17, 59, tzinfo=timezone.utc),
        ),
        (
            "2026-12-18T18:00:00Z",
            "2026-12-18T22:30:00+05:00",
        ),
    ],
)
def test_scan_result_rejects_completed_before_started(started_at, completed_at):
    with pytest.raises(ValidationError):
        ScanResult(
            target_path="/repo",
            started_at=started_at,
            completed_at=completed_at,
        )


def test_scan_result_computes_severity_summary_when_omitted():
    findings = [
        _make_finding("VG-1", Severity.CRITICAL),
        _make_finding("VG-2", Severity.HIGH),
        _make_finding("VG-3", Severity.HIGH),
        _make_finding("VG-4", Severity.MEDIUM),
        _make_finding("VG-5", Severity.MEDIUM),
        _make_finding("VG-6", Severity.MEDIUM),
        _make_finding("VG-7", Severity.LOW),
    ]

    result = ScanResult(
        target_path="/repo",
        started_at="2026-12-18T17:00:00Z",
        findings=findings,
    )

    assert result.severity_summary == SeveritySummary(
        critical=1,
        high=2,
        medium=3,
        low=1,
    )


def test_scan_result_omitted_summary_defaults_all_levels_to_zero():
    result = ScanResult(
        target_path="/repo",
        started_at="2026-12-18T17:00:00Z",
    )

    assert result.severity_summary == SeveritySummary(
        critical=0,
        high=0,
        medium=0,
        low=0,
    )


def test_scan_result_accepts_explicit_matching_severity_summary():
    findings = [
        _make_finding("VG-1", Severity.CRITICAL),
        _make_finding("VG-2", Severity.LOW),
    ]
    summary = SeveritySummary(critical=1, high=0, medium=0, low=1)

    result = ScanResult(
        target_path="/repo",
        started_at="2026-12-18T17:00:00Z",
        findings=findings,
        severity_summary=summary,
    )

    assert result.severity_summary == summary


@pytest.mark.parametrize(
    "bad_summary",
    [
        SeveritySummary(critical=0, high=1, medium=1, low=1),
        SeveritySummary(critical=1, high=0, medium=1, low=1),
        SeveritySummary(critical=1, high=1, medium=0, low=1),
        SeveritySummary(critical=1, high=1, medium=1, low=0),
        SeveritySummary(),
    ],
)
def test_scan_result_rejects_inconsistent_severity_summary(bad_summary):
    findings = [
        _make_finding("VG-1", Severity.CRITICAL),
        _make_finding("VG-2", Severity.HIGH),
        _make_finding("VG-3", Severity.MEDIUM),
        _make_finding("VG-4", Severity.LOW),
    ]

    with pytest.raises(ValidationError):
        ScanResult(
            target_path="/repo",
            started_at="2026-12-18T17:00:00Z",
            findings=findings,
            severity_summary=bad_summary,
        )


def test_scan_result_json_round_trip():
    result = ScanResult(
        target_path="/repo",
        started_at="2026-12-18T17:00:00Z",
        completed_at="2026-12-18T17:01:00Z",
        findings=[_make_finding("VG-1", Severity.HIGH)],
        scanner_statuses={
            "gitleaks": ScannerStatus.SUCCESS,
            "semgrep": ScannerStatus.FAILED,
            "osv": ScannerStatus.SKIPPED,
        },
        errors=["semgrep failed"],
    )

    payload = result.model_dump_json()
    restored = ScanResult.model_validate_json(payload)

    assert restored == result
