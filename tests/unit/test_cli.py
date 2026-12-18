
"""Tests for VibeGuard command-line interface."""

from pathlib import Path

import pytest
from typer.testing import CliRunner

from vibeguard import __version__
from vibeguard.cli import app

runner = CliRunner()


def test_help():
    result = runner.invoke(app, ["--help"])

    assert result.exit_code == 0
    assert "Local repository security auditor" in result.output
    assert "scan" in result.output


def test_version():
    result = runner.invoke(app, ["--version"])

    assert result.exit_code == 0
    assert __version__ in result.output


def test_scan_help():
    result = runner.invoke(app, ["scan", "--help"])

    assert result.exit_code == 0
    assert "--format" in result.output
    assert "--output" in result.output
    assert "--fail-on" in result.output
    assert "--offline" in result.output
    assert "--scanners" in result.output
    assert "--config" in result.output


def test_scan_valid_directory(target_dir):
    result = runner.invoke(app, ["scan", str(target_dir)])

    assert result.exit_code == 0
    assert "Scanning is not implemented yet" in result.output


def test_scan_nonexistent_path(tmp_path):
    missing = tmp_path / "nonexistent"

    result = runner.invoke(app, ["scan", str(missing)])

    assert result.exit_code == 1
    assert "does not exist" in result.output


def test_scan_file_instead_of_directory(tmp_path):
    file_path = tmp_path / "example.py"
    file_path.write_text("print('hello')", encoding="utf-8")

    result = runner.invoke(app, ["scan", str(file_path)])

    assert result.exit_code == 1
    assert "must be a directory" in result.output


def test_scan_invalid_format(target_dir):
    result = runner.invoke(
        app,
        ["scan", str(target_dir), "--format", "xml"],
    )

    assert result.exit_code == 1
    assert "Format must be json or html" in result.output


def test_scan_invalid_fail_on(target_dir):
    result = runner.invoke(
        app,
        ["scan", str(target_dir), "--fail-on", "urgent"],
    )

    assert result.exit_code == 1
    assert "fail-on must be" in result.output


def test_scan_with_config(target_dir, sample_config_file):
    result = runner.invoke(
        app,
        [
            "scan",
            str(target_dir),
            "--config",
            str(sample_config_file),
        ],
    )

    assert result.exit_code == 0
    assert "gitleaks, semgrep" in result.output


def test_scan_with_output_option(target_dir, tmp_path):
    output_path = tmp_path / "report.json"

    result = runner.invoke(
        app,
        ["scan", str(target_dir), "--output", str(output_path)],
    )

    assert result.exit_code == 0
    assert str(output_path) in result.output


def test_scan_with_scanner_override(target_dir):
    result = runner.invoke(
        app,
        ["scan", str(target_dir), "--scanners", "gitleaks,semgrep"],
    )

    assert result.exit_code == 0
    assert "gitleaks, semgrep" in result.output


def test_scan_default_fail_on_is_high(target_dir):
    result = runner.invoke(app, ["scan", str(target_dir)])

    assert result.exit_code == 0
    assert "Fail threshold: high" in result.output


def test_scan_normalizes_fail_on_argument(target_dir):
    result = runner.invoke(
        app,
        ["scan", str(target_dir), "--fail-on", " CRITICAL "],
    )

    assert result.exit_code == 0
    assert "Fail threshold: critical" in result.output


def test_scan_uses_config_fail_on_when_cli_omitted(target_dir, tmp_path):
    config_file = tmp_path / ".vibeguard.yml"
    config_file.write_text("fail_on: critical\n", encoding="utf-8")

    result = runner.invoke(
        app,
        ["scan", str(target_dir), "--config", str(config_file)],
    )

    assert result.exit_code == 0
    assert "Fail threshold: critical" in result.output


def test_scan_cli_fail_on_overrides_config(target_dir, tmp_path):
    config_file = tmp_path / ".vibeguard.yml"
    config_file.write_text("fail_on: critical\n", encoding="utf-8")

    result = runner.invoke(
        app,
        [
            "scan",
            str(target_dir),
            "--config",
            str(config_file),
            "--fail-on",
            "low",
        ],
    )

    assert result.exit_code == 0
    assert "Fail threshold: low" in result.output


def test_scan_rejects_unsupported_scanner(target_dir):
    result = runner.invoke(
        app,
        ["scan", str(target_dir), "--scanners", "gitleaks,trivy"],
    )

    assert result.exit_code == 1
    assert "Unsupported scanner" in result.output


def test_scan_rejects_scanner_with_rich_markup_safely(target_dir):
    result = runner.invoke(
        app,
        ["scan", str(target_dir), "--scanners", "[red]bad[/red]"],
    )

    assert result.exit_code == 1
    assert "Unsupported scanner" in result.output
    assert "[red]bad[/red]" in result.output


@pytest.mark.parametrize(
    "scanners_arg",
    ["", " , ", "gitleaks,,osv", "gitleaks,"],
)
def test_scan_rejects_empty_scanner_entries(target_dir, scanners_arg):
    result = runner.invoke(
        app,
        ["scan", str(target_dir), "--scanners", scanners_arg],
    )

    assert result.exit_code == 1
    assert "Scanner names cannot be empty" in result.output


def test_scan_normalizes_and_deduplicates_scanners(target_dir):
    result = runner.invoke(
        app,
        [
            "scan",
            str(target_dir),
            "--scanners",
            " OSV , Gitleaks , osv , Semgrep , GITLEAKS ",
        ],
    )

    assert result.exit_code == 0
    assert "Scanners: osv, gitleaks, semgrep" in result.output


def test_scan_escapes_rich_markup_in_paths_and_output(
    target_dir, tmp_path, monkeypatch
):
    monkeypatch.chdir(tmp_path)
    missing_with_brackets = Path("missing[red]repo")

    missing_result = runner.invoke(
        app, ["scan", str(missing_with_brackets)]
    )

    assert missing_result.exit_code == 1
    assert "missing[red]repo" in missing_result.output

    output_with_brackets = tmp_path / "report[bold].json"
    output_result = runner.invoke(
        app,
        ["scan", str(target_dir), "--output", str(output_with_brackets)],
    )

    assert output_result.exit_code == 0
    assert str(output_with_brackets) in output_result.output


def test_scan_escapes_rich_markup_in_validation_errors(target_dir, tmp_path):
    config_file = tmp_path / "invalid.yml"
    config_file.write_text("unknown_option: true\n", encoding="utf-8")

    result = runner.invoke(
        app,
        ["scan", str(target_dir), "--config", str(config_file)],
    )

    assert result.exit_code == 1
    assert "Configuration error:" in result.output
    assert "[type=extra_forbidden" in result.output


def test_scan_missing_config_file(target_dir, tmp_path):
    missing_config = tmp_path / "missing.yml"

    result = runner.invoke(
        app,
        ["scan", str(target_dir), "--config", str(missing_config)],
    )

    assert result.exit_code == 1
    assert "Configuration error:" in result.output
    assert "Configuration file not found" in result.output


def test_scan_directory_as_config_file(target_dir, tmp_path):
    config_dir = tmp_path / "config_dir"
    config_dir.mkdir()

    result = runner.invoke(
        app,
        ["scan", str(target_dir), "--config", str(config_dir)],
    )

    assert result.exit_code == 1
    assert "Configuration error:" in result.output
    assert "must be a file" in result.output


def test_scan_invalid_utf8_config_file(target_dir, tmp_path):
    config_file = tmp_path / "bad.yml"
    config_file.write_bytes(b"\xff\xfe\xfa")

    result = runner.invoke(
        app,
        ["scan", str(target_dir), "--config", str(config_file)],
    )

    assert result.exit_code == 1
    assert "Configuration error:" in result.output
    assert "UTF-8" in result.output
