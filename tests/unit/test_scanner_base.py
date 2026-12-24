"""Tests for VibeGuard base scanner protocol and data structures."""

from dataclasses import FrozenInstanceError

import pytest

from vibeguard.config import ScanConfig
from vibeguard.models import ScannerStatus
from vibeguard.scanners.base import ScanContext, Scanner, ScannerRunResult


def test_scan_context_creation_and_defaults(target_dir):
    config = ScanConfig()
    context = ScanContext(
        target_path=target_dir,
        config=config,
        offline=False,
    )

    assert context.target_path == target_dir
    assert context.config is config
    assert context.offline is False
    assert context.timeout_seconds == 120


def test_scan_context_is_frozen(target_dir):
    context = ScanContext(
        target_path=target_dir,
        config=ScanConfig(),
        offline=False,
    )

    with pytest.raises(FrozenInstanceError):
        context.offline = True  # type: ignore[misc]


@pytest.mark.parametrize(
    "invalid_offline",
    ["false", "true", "", 0, 1, None, []],
)
def test_scan_context_rejects_non_bool_offline(target_dir, invalid_offline):
    with pytest.raises(TypeError, match="offline must be a bool"):
        ScanContext(
            target_path=target_dir,
            config=ScanConfig(),
            offline=invalid_offline,  # type: ignore[arg-type]
        )


def test_scan_context_rejects_offline_false_when_config_offline_true(target_dir):
    config = ScanConfig(offline=True)

    with pytest.raises(ValueError, match="config.offline is True"):
        ScanContext(
            target_path=target_dir,
            config=config,
            offline=False,
        )


def test_scan_context_allows_offline_override_true(target_dir):
    context = ScanContext(
        target_path=target_dir,
        config=ScanConfig(offline=False),
        offline=True,
        timeout_seconds=60,
    )

    assert context.offline is True
    assert context.timeout_seconds == 60


@pytest.mark.parametrize("bad_timeout", [0, -1, -120])
def test_scan_context_rejects_non_positive_timeout(target_dir, bad_timeout):
    with pytest.raises(ValueError, match="greater than zero"):
        ScanContext(
            target_path=target_dir,
            config=ScanConfig(),
            offline=False,
            timeout_seconds=bad_timeout,
        )


@pytest.mark.parametrize("bad_timeout", [True, False, "120", 12.5, None])
def test_scan_context_rejects_invalid_timeout_type(target_dir, bad_timeout):
    with pytest.raises(TypeError, match="timeout_seconds must be an int"):
        ScanContext(
            target_path=target_dir,
            config=ScanConfig(),
            offline=False,
            timeout_seconds=bad_timeout,  # type: ignore[arg-type]
        )


def test_scan_context_explicitly_rejects_bool_true_timeout(target_dir):
    with pytest.raises(TypeError, match="timeout_seconds must be an int"):
        ScanContext(
            target_path=target_dir,
            config=ScanConfig(),
            offline=False,
            timeout_seconds=True,
        )


@pytest.mark.parametrize("bad_target_path", ["repo", 123, None])
def test_scan_context_rejects_invalid_target_path_type(bad_target_path):
    with pytest.raises(TypeError, match="target_path"):
        ScanContext(
            target_path=bad_target_path,  # type: ignore[arg-type]
            config=ScanConfig(),
            offline=False,
        )


@pytest.mark.parametrize("bad_config", [{"offline": False}, "config.yml", None])
def test_scan_context_rejects_invalid_config_type(target_dir, bad_config):
    with pytest.raises(TypeError, match="config"):
        ScanContext(
            target_path=target_dir,
            config=bad_config,  # type: ignore[arg-type]
            offline=False,
        )


def test_scanner_run_result_success_defaults():
    result = ScannerRunResult(
        scanner="gitleaks",
        status=ScannerStatus.SUCCESS,
        raw_findings=({"RuleID": "generic-api-key"},),
        warnings=("partial warning",),
    )

    assert result.scanner == "gitleaks"
    assert result.status is ScannerStatus.SUCCESS
    assert result.raw_findings == ({"RuleID": "generic-api-key"},)
    assert result.warnings == ("partial warning",)
    assert result.error is None


def test_scanner_run_result_is_frozen():
    result = ScannerRunResult(
        scanner="osv",
        status=ScannerStatus.SKIPPED,
        warnings=("OSV skipped in offline mode.",),
    )

    with pytest.raises(FrozenInstanceError):
        result.status = ScannerStatus.SUCCESS  # type: ignore[misc]


def test_scanner_run_result_failed_requires_non_empty_error():
    result = ScannerRunResult(
        scanner="semgrep",
        status=ScannerStatus.FAILED,
        error="Semgrep executable not found.",
    )
    assert result.error == "Semgrep executable not found."

    for invalid_error in (None, "", "   "):
        with pytest.raises(ValueError, match="when status is FAILED"):
            ScannerRunResult(
                scanner="semgrep",
                status=ScannerStatus.FAILED,
                error=invalid_error,
            )


@pytest.mark.parametrize("status", [ScannerStatus.SUCCESS, ScannerStatus.SKIPPED])
def test_scanner_run_result_non_failed_rejects_error(status):
    with pytest.raises(ValueError, match="error must be None"):
        ScannerRunResult(
            scanner="osv",
            status=status,
            error="unexpected error text",
        )


def test_scanner_run_result_rejects_lists_for_tuple_fields():
    with pytest.raises(TypeError, match="raw_findings must be a tuple"):
        ScannerRunResult(
            scanner="gitleaks",
            status=ScannerStatus.SUCCESS,
            raw_findings=[],  # type: ignore[arg-type]
        )

    with pytest.raises(TypeError, match="warnings must be a tuple"):
        ScannerRunResult(
            scanner="gitleaks",
            status=ScannerStatus.SKIPPED,
            warnings=["warn"],  # type: ignore[arg-type]
        )


@pytest.mark.parametrize(
    "bad_raw_findings",
    [
        (["not-a-dict"],),
        ("finding",),
        ({"RuleID": "ok"}, 123),
        (None,),
    ],
)
def test_scanner_run_result_rejects_non_dict_raw_findings_items(bad_raw_findings):
    with pytest.raises(TypeError, match="raw_findings must be dicts"):
        ScannerRunResult(
            scanner="gitleaks",
            status=ScannerStatus.SUCCESS,
            raw_findings=bad_raw_findings,  # type: ignore[arg-type]
        )


@pytest.mark.parametrize(
    "bad_warnings",
    [
        (123,),
        ("valid warning", None),
        (["nested"],),
    ],
)
def test_scanner_run_result_rejects_non_str_warning_items(bad_warnings):
    with pytest.raises(TypeError, match="warnings must be strings"):
        ScannerRunResult(
            scanner="semgrep",
            status=ScannerStatus.SKIPPED,
            warnings=bad_warnings,  # type: ignore[arg-type]
        )


def test_scanner_run_result_rejects_invalid_scanner_or_status():
    with pytest.raises(ValueError, match="non-empty string"):
        ScannerRunResult(scanner="   ", status=ScannerStatus.SUCCESS)

    with pytest.raises(TypeError, match="ScannerStatus"):
        ScannerRunResult(
            scanner="gitleaks",
            status="success",  # type: ignore[arg-type]
        )

    with pytest.raises(TypeError, match="error must be a string or None"):
        ScannerRunResult(
            scanner="gitleaks",
            status=ScannerStatus.FAILED,
            error=123,  # type: ignore[arg-type]
        )


def test_scanner_protocol_satisfied_by_structural_implementation(target_dir):
    class FakeScanner:
        @property
        def name(self) -> str:
            return "gitleaks"

        def is_available(self) -> bool:
            return True

        def scan(self, context: ScanContext) -> ScannerRunResult:
            return ScannerRunResult(
                scanner=self.name,
                status=ScannerStatus.SUCCESS,
            )

    scanner: Scanner = FakeScanner()
    context = ScanContext(
        target_path=target_dir,
        config=ScanConfig(),
        offline=False,
    )

    assert scanner.name == "gitleaks"
    assert scanner.is_available() is True
    assert scanner.scan(context).status is ScannerStatus.SUCCESS