
"""Tests for VibeGuard canonical data models."""

import pytest
from pydantic import ValidationError

from vibeguard.models import (
    Category,
    Finding,
    Location,
    ScannerSource,
    Severity,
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
