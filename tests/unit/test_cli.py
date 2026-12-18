
"""Tests for VibeGuard command-line interface."""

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
