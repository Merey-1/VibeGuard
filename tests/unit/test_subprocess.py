"""Tests for VibeGuard safe subprocess execution helper."""

import os
import subprocess
import threading
from types import SimpleNamespace

import pytest

from vibeguard.scanners._subprocess import (
    CommandResult,
    is_executable_available,
    run_command,
)


def test_is_executable_available(mocker):
    which = mocker.patch(
        "vibeguard.scanners._subprocess.shutil.which",
        side_effect=["/usr/bin/gitleaks", None],
    )

    assert is_executable_available("gitleaks") is True
    assert is_executable_available("semgrep") is False
    assert which.call_count == 2


@pytest.mark.parametrize("bad_name", ["", "   "])
def test_is_executable_available_rejects_empty_name(bad_name):
    with pytest.raises(ValueError, match="cannot be empty"):
        is_executable_available(bad_name)


def test_run_command_rejects_invalid_args(target_dir):
    with pytest.raises(ValueError, match="cannot be empty"):
        run_command([])

    with pytest.raises(TypeError, match="sequence of strings"):
        run_command("gitleaks detect")

    with pytest.raises(TypeError, match="must be strings"):
        run_command(["gitleaks", 123])  # type: ignore[list-item]

    with pytest.raises(ValueError, match="Executable name cannot be empty"):
        run_command(["   ", "--version"])

    with pytest.raises(TypeError, match="cwd must be a Path"):
        run_command(["gitleaks"], cwd=str(target_dir))  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "bad_timeout",
    [
        0,
        -5,
        -0.1,
        float("nan"),
        float("inf"),
        float("-inf"),
    ],
)
def test_run_command_rejects_invalid_timeout_values(bad_timeout):
    with pytest.raises(ValueError, match="timeout_seconds must"):
        run_command(["gitleaks"], timeout_seconds=bad_timeout)


@pytest.mark.parametrize(
    "huge_timeout",
    [
        10**500,
        1e308,
        threading.TIMEOUT_MAX + 1,
    ],
)
def test_run_command_rejects_overflowing_timeout_without_overflow_error(
    huge_timeout,
):
    with pytest.raises(ValueError, match="must not exceed"):
        run_command(["gitleaks"], timeout_seconds=huge_timeout)


@pytest.mark.parametrize("bad_timeout", [True, False, "10"])
def test_run_command_rejects_invalid_timeout_types(bad_timeout):
    with pytest.raises(TypeError, match="timeout_seconds must be a number"):
        run_command(["gitleaks"], timeout_seconds=bad_timeout)  # type: ignore[arg-type]


def test_run_command_accepts_float_timeout_boundary(mocker):
    mocker.patch(
        "vibeguard.scanners._subprocess.shutil.which",
        return_value="/usr/bin/gitleaks",
    )
    mock_run = mocker.patch(
        "vibeguard.scanners._subprocess.subprocess.run",
        return_value=SimpleNamespace(returncode=0, stdout="", stderr=""),
    )

    result = run_command(["gitleaks", "--version"], timeout_seconds=0.5)

    assert result.returncode == 0
    assert mock_run.call_args.kwargs["timeout"] == 0.5


def test_run_command_success_and_safe_subprocess_flags(mocker, target_dir):
    mocker.patch(
        "vibeguard.scanners._subprocess.shutil.which",
        return_value="/usr/bin/gitleaks",
    )
    mock_run = mocker.patch(
        "vibeguard.scanners._subprocess.subprocess.run",
        return_value=SimpleNamespace(
            returncode=0,
            stdout='{"ok": true}',
            stderr="",
        ),
    )

    result = run_command(
        ["gitleaks", "detect", "--no-banner"],
        cwd=target_dir,
        timeout_seconds=45,
    )

    assert result == CommandResult(
        command=("gitleaks", "detect", "--no-banner"),
        returncode=0,
        stdout='{"ok": true}',
        stderr="",
    )
    mock_run.assert_called_once_with(
        ["/usr/bin/gitleaks", "detect", "--no-banner"],
        cwd=str(target_dir),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=45,
        env=None,
        shell=False,
        check=False,
    )


def test_run_command_preserves_nonzero_returncode_without_error(mocker):
    mocker.patch(
        "vibeguard.scanners._subprocess.shutil.which",
        return_value="/usr/bin/gitleaks",
    )
    mocker.patch(
        "vibeguard.scanners._subprocess.subprocess.run",
        return_value=SimpleNamespace(
            returncode=1,
            stdout="[]",
            stderr="leaks found",
        ),
    )

    result = run_command(["gitleaks", "detect"])

    assert result.returncode == 1
    assert result.stdout == "[]"
    assert result.stderr == "leaks found"
    assert result.error is None
    assert result.timed_out is False
    assert result.missing_executable is False


def test_run_command_missing_executable_does_not_invoke_subprocess(mocker):
    mocker.patch(
        "vibeguard.scanners._subprocess.shutil.which",
        return_value=None,
    )
    mock_run = mocker.patch("vibeguard.scanners._subprocess.subprocess.run")

    result = run_command(["gitleaks", "detect"])

    assert result.returncode is None
    assert result.missing_executable is True
    assert result.timed_out is False
    assert result.error == "Executable not found: gitleaks"
    mock_run.assert_not_called()


def test_run_command_missing_cwd_is_not_classified_as_missing_executable(
    mocker, tmp_path
):
    mocker.patch(
        "vibeguard.scanners._subprocess.shutil.which",
        return_value="/usr/bin/gitleaks",
    )
    mock_run = mocker.patch("vibeguard.scanners._subprocess.subprocess.run")
    missing_cwd = tmp_path / "does_not_exist"

    result = run_command(["gitleaks", "detect"], cwd=missing_cwd)

    assert result.returncode is None
    assert result.missing_executable is False
    assert result.error is not None
    assert "Working directory does not exist" in result.error
    mock_run.assert_not_called()


def test_run_command_file_as_cwd_is_rejected_without_missing_executable(
    mocker, tmp_path
):
    mocker.patch(
        "vibeguard.scanners._subprocess.shutil.which",
        return_value="/usr/bin/gitleaks",
    )
    mock_run = mocker.patch("vibeguard.scanners._subprocess.subprocess.run")
    file_cwd = tmp_path / "file.txt"
    file_cwd.write_text("x", encoding="utf-8")

    result = run_command(["gitleaks", "detect"], cwd=file_cwd)

    assert result.returncode is None
    assert result.missing_executable is False
    assert result.error is not None
    assert "not a directory" in result.error
    mock_run.assert_not_called()


def test_run_command_distinguishes_runtime_file_not_found_causes(
    mocker, target_dir
):
    mocker.patch(
        "vibeguard.scanners._subprocess.shutil.which",
        return_value="/usr/bin/semgrep",
    )
    mocker.patch(
        "vibeguard.scanners._subprocess.subprocess.run",
        side_effect=FileNotFoundError(2, "No such file", "/missing/helper"),
    )

    result = run_command(["semgrep", "scan"], cwd=target_dir)

    assert result.returncode is None
    assert result.missing_executable is False
    assert result.error is not None
    assert "Failed to execute 'semgrep'" in result.error


def test_run_command_detects_missing_executable_if_binary_vanishes(mocker):
    mocker.patch(
        "vibeguard.scanners._subprocess.shutil.which",
        side_effect=["/usr/bin/semgrep", None],
    )
    mocker.patch(
        "vibeguard.scanners._subprocess.subprocess.run",
        side_effect=FileNotFoundError(2, "No such file", "/usr/bin/semgrep"),
    )

    result = run_command(["semgrep", "scan"])

    assert result.returncode is None
    assert result.missing_executable is True
    assert result.error == "Executable not found: semgrep"


def test_run_command_permission_error(mocker):
    mocker.patch(
        "vibeguard.scanners._subprocess.shutil.which",
        return_value="/usr/bin/gitleaks",
    )
    mocker.patch(
        "vibeguard.scanners._subprocess.subprocess.run",
        side_effect=PermissionError(13, "Permission denied"),
    )

    result = run_command(["gitleaks", "detect"])

    assert result.returncode is None
    assert result.missing_executable is False
    assert result.timed_out is False
    assert result.error is not None
    assert "Permission denied" in result.error


def test_run_command_generic_os_error(mocker):
    mocker.patch(
        "vibeguard.scanners._subprocess.shutil.which",
        return_value="/usr/bin/gitleaks",
    )
    mocker.patch(
        "vibeguard.scanners._subprocess.subprocess.run",
        side_effect=OSError("Exec format error"),
    )

    result = run_command(["gitleaks", "detect"])

    assert result.returncode is None
    assert result.missing_executable is False
    assert result.error is not None
    assert "Failed to execute 'gitleaks'" in result.error


def test_run_command_timeout_discards_output_and_prevents_secret_leak(mocker):
    mocker.patch(
        "vibeguard.scanners._subprocess.shutil.which",
        return_value="/usr/bin/gitleaks",
    )
    mocker.patch(
        "vibeguard.scanners._subprocess.subprocess.run",
        side_effect=subprocess.TimeoutExpired(
            cmd=["/usr/bin/gitleaks"],
            timeout=5,
            output=b"SECRET_API_KEY=super_secret_value",
            stderr=b"STDERR_SECRET_FRAGMENT",
        ),
    )

    result = run_command(["gitleaks", "detect"], timeout_seconds=5)

    assert result.returncode is None
    assert result.timed_out is True
    assert result.missing_executable is False
    assert result.stdout == ""
    assert result.stderr == ""
    assert result.error == "Command 'gitleaks' timed out after 5s."
    assert "super_secret_value" not in result.error
    assert "STDERR_SECRET_FRAGMENT" not in result.error


def test_run_command_merges_env_with_os_environ(mocker, monkeypatch):
    monkeypatch.setenv("VIBEGUARD_EXISTING_ENV", "keep_me")
    which_mock = mocker.patch(
        "vibeguard.scanners._subprocess.shutil.which",
        return_value="/custom/bin/semgrep",
    )
    mock_run = mocker.patch(
        "vibeguard.scanners._subprocess.subprocess.run",
        return_value=SimpleNamespace(returncode=0, stdout="", stderr=""),
    )

    result = run_command(
        ["semgrep", "--version"],
        env={"SEMGREP_SEND_METRICS": "off", "PATH": "/custom/bin"},
    )

    assert result.returncode == 0
    which_mock.assert_called_once_with("semgrep", path="/custom/bin")
    passed_env = mock_run.call_args.kwargs["env"]
    assert passed_env is not None
    assert passed_env["VIBEGUARD_EXISTING_ENV"] == "keep_me"
    assert passed_env["SEMGREP_SEND_METRICS"] == "off"
    assert passed_env["PATH"] == "/custom/bin"
    assert "VIBEGUARD_EXISTING_ENV" in os.environ