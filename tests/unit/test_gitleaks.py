"""Tests for VibeGuard Gitleaks scanner adapter."""

import json
import os
import stat
from pathlib import Path

import pytest

from vibeguard.config import ScanConfig
from vibeguard.models import ScannerStatus
from vibeguard.scanners._subprocess import CommandResult
from vibeguard.scanners.base import ScanContext, Scanner
from vibeguard.scanners.gitleaks import (
    TRUSTED_GITLEAKS_CONFIG_TOML,
    GitleaksScanner,
)


def _get_flag_value(args: list[str], flag: str) -> str:
    index = args.index(flag)
    return args[index + 1]


def _make_context(
    target_dir: Path,
    *,
    exclude: list[str] | None = None,
    max_file_size: int = 1_000_000,
    timeout_seconds: int = 120,
    offline: bool = False,
) -> ScanContext:
    config = ScanConfig(
        exclude=exclude or [],
        max_file_size=max_file_size,
    )
    return ScanContext(
        target_path=target_dir,
        config=config,
        offline=offline,
        timeout_seconds=timeout_seconds,
    )


def test_scanner_interface_and_name(mocker):
    scanner: Scanner = GitleaksScanner()
    which = mocker.patch(
        "vibeguard.scanners.gitleaks.is_executable_available",
        side_effect=[True, False],
    )

    assert scanner.name == "gitleaks"
    assert scanner.is_available() is True
    assert scanner.is_available() is False
    assert which.call_count == 2


@pytest.mark.parametrize("bad_exec", ["", "   ", 123])
def test_scanner_rejects_empty_executable(bad_exec):
    with pytest.raises(ValueError, match="cannot be empty"):
        GitleaksScanner(executable=bad_exec)  # type: ignore[arg-type]


def test_scan_fails_when_gitleaks_unavailable(mocker, target_dir):
    mocker.patch(
        "vibeguard.scanners.gitleaks.is_executable_available",
        return_value=False,
    )
    mock_run = mocker.patch("vibeguard.scanners.gitleaks.run_command")
    scanner = GitleaksScanner()

    result = scanner.scan(_make_context(target_dir))

    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()
    assert result.error is not None
    assert "not found" in result.error
    mock_run.assert_not_called()


def test_scan_rejects_missing_and_file_targets(mocker, tmp_path):
    mock_run = mocker.patch("vibeguard.scanners.gitleaks.run_command")
    scanner = GitleaksScanner()

    missing_result = scanner.scan(_make_context(tmp_path / "missing"))
    assert missing_result.status is ScannerStatus.FAILED
    assert missing_result.raw_findings == ()
    assert missing_result.error == "Target directory does not exist."

    file_target = tmp_path / "not_a_dir.py"
    file_target.write_text("x = 1\n", encoding="utf-8")
    file_result = scanner.scan(_make_context(file_target))
    assert file_result.status is ScannerStatus.FAILED
    assert file_result.raw_findings == ()
    assert file_result.error == "Target path must be a directory."

    mock_run.assert_not_called()


def test_scan_handles_target_resolve_runtime_error(mocker, target_dir):
    mock_run = mocker.patch("vibeguard.scanners.gitleaks.run_command")
    orig_resolve = Path.resolve

    def guarded_resolve(self, *args, **kwargs):
        if self == target_dir:
            raise RuntimeError("Symlink loop at /secret/repo/path")
        return orig_resolve(self, *args, **kwargs)

    mocker.patch.object(Path, "resolve", autospec=True, side_effect=guarded_resolve)

    result = GitleaksScanner().scan(_make_context(target_dir))

    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()
    assert result.error == "Unable to resolve target directory."
    assert "Symlink loop" not in result.error
    assert "/secret/repo/path" not in result.error
    assert str(target_dir) not in result.error
    mock_run.assert_not_called()


def test_scan_fails_closed_when_repo_gitleaksignore_exists(mocker, target_dir):
    ignore_file = target_dir / ".gitleaksignore"
    ignore_file.write_text("some-fingerprint\n", encoding="utf-8")
    mocker.patch(
        "vibeguard.scanners.gitleaks.is_executable_available",
        return_value=True,
    )
    mock_run = mocker.patch("vibeguard.scanners.gitleaks.run_command")

    result = GitleaksScanner().scan(
        _make_context(target_dir, exclude=[".venv/"])
    )

    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()
    assert result.error is not None
    assert ".gitleaksignore" in result.error
    assert "suppress findings" in result.error
    assert len(result.warnings) == 1
    assert ignore_file.read_text(encoding="utf-8") == "some-fingerprint\n"
    mock_run.assert_not_called()


@pytest.mark.parametrize(
    ("exc", "expected_error"),
    [
        (
            PermissionError(13, "RAW_SECRET_PATH_ACCESS_DENIED"),
            "Permission denied inspecting .gitleaksignore in target directory.",
        ),
        (
            OSError(5, "RAW_FILESYSTEM_DETAIL"),
            "Filesystem error inspecting .gitleaksignore in target directory.",
        ),
    ],
)
def test_scan_fails_on_gitleaksignore_filesystem_errors(
    mocker, target_dir, exc, expected_error
):
    mocker.patch(
        "vibeguard.scanners.gitleaks.is_executable_available",
        return_value=True,
    )
    mock_run = mocker.patch("vibeguard.scanners.gitleaks.run_command")
    ignore_path = target_dir.resolve() / ".gitleaksignore"
    orig_lstat = Path.lstat

    def guarded_lstat(self, *args, **kwargs):
        if self == ignore_path:
            raise exc
        return orig_lstat(self, *args, **kwargs)

    mocker.patch.object(Path, "lstat", autospec=True, side_effect=guarded_lstat)

    result = GitleaksScanner().scan(_make_context(target_dir))

    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()
    assert result.error == expected_error
    assert "RAW_SECRET_PATH" not in result.error
    assert "RAW_FILESYSTEM_DETAIL" not in result.error
    mock_run.assert_not_called()


@pytest.mark.parametrize(
    "version_stdout",
    [
        "8.19.0\n",
        "v8.21.2\n",
        "8.19.0+build123\n",
        "gitleaks version 8.21.2\n",
        "gitleaks version v8.19.0\n",
    ],
)
def test_scan_accepts_supported_stable_versions(
    mocker, target_dir, version_stdout
):
    mocker.patch(
        "vibeguard.scanners.gitleaks.is_executable_available",
        return_value=True,
    )

    def fake_run(args, **kwargs):
        if args[1] == "version":
            return CommandResult(command=tuple(args), returncode=0, stdout=version_stdout)
        report_path = Path(_get_flag_value(args, "--report-path"))
        report_path.write_text("[]", encoding="utf-8")
        return CommandResult(command=tuple(args), returncode=0)

    mocker.patch("vibeguard.scanners.gitleaks.run_command", side_effect=fake_run)
    scanner = GitleaksScanner()

    result = scanner.scan(_make_context(target_dir))

    assert result.status is ScannerStatus.SUCCESS
    assert result.raw_findings == ()


@pytest.mark.parametrize(
    "bad_version_stdout",
    [
        "8.18.9\n",
        "7.6.1\n",
        "8.19.0-rc1\n",
        "8.20.0-rc1\n",
        "v8.20.0-alpha.1\n",
        "unrelated warning mentioning 9.0.0\n",
        "8.19.0\n8.20.0\n",
        "unknown\n",
        "",
    ],
)
def test_scan_rejects_unsupported_prerelease_or_ambiguous_versions(
    mocker, target_dir, bad_version_stdout
):
    mocker.patch(
        "vibeguard.scanners.gitleaks.is_executable_available",
        return_value=True,
    )
    calls = []

    def fake_run(args, **kwargs):
        calls.append(args)
        return CommandResult(
            command=tuple(args),
            returncode=0,
            stdout=bad_version_stdout,
            stderr="RAW_STDERR_SECRET",
        )

    mocker.patch("vibeguard.scanners.gitleaks.run_command", side_effect=fake_run)
    scanner = GitleaksScanner()

    result = scanner.scan(_make_context(target_dir))

    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()
    assert result.error is not None
    assert "RAW_STDERR_SECRET" not in result.error
    assert "unrelated warning" not in result.error
    assert "rc1" not in result.error
    assert len(calls) == 1


def test_scan_non_git_directory_runs_dir_only_with_trusted_flags_and_cleanup(
    mocker, target_dir
):
    mocker.patch(
        "vibeguard.scanners.gitleaks.is_executable_available",
        return_value=True,
    )
    recorded_commands: list[list[str]] = []
    observed_temp_paths: list[tuple[Path, Path, Path]] = []

    def fake_run(args, **kwargs):
        recorded_commands.append(list(args))
        if args[:2] == ["gitleaks", "version"]:
            return CommandResult(command=tuple(args), returncode=0, stdout="8.21.2\n")

        config_path = Path(_get_flag_value(args, "--config"))
        ignore_path = Path(_get_flag_value(args, "--gitleaks-ignore-path"))
        report_path = Path(_get_flag_value(args, "--report-path"))
        observed_temp_paths.append((config_path, ignore_path, report_path))

        assert config_path.is_file()
        assert config_path.read_text(encoding="utf-8") == TRUSTED_GITLEAKS_CONFIG_TOML
        assert ignore_path.is_file()
        assert ignore_path.read_text(encoding="utf-8") == ""
        assert target_dir.resolve() not in config_path.parents
        assert target_dir.resolve() not in ignore_path.parents
        assert target_dir.resolve() not in report_path.parents

        report_path.write_text("[]", encoding="utf-8")
        return CommandResult(command=tuple(args), returncode=0)

    mocker.patch("vibeguard.scanners.gitleaks.run_command", side_effect=fake_run)
    scanner = GitleaksScanner()

    result = scanner.scan(_make_context(target_dir, offline=True))

    assert result.status is ScannerStatus.SUCCESS
    assert result.raw_findings == ()
    assert result.warnings == ()
    assert [cmd[0:2] for cmd in recorded_commands] == [
        ["gitleaks", "version"],
        ["gitleaks", "dir"],
    ]

    dir_cmd = recorded_commands[1]
    assert "--config" in dir_cmd
    assert "--gitleaks-ignore-path" in dir_cmd
    assert "--ignore-gitleaks-allow" in dir_cmd
    assert "--report-format" in dir_cmd
    assert _get_flag_value(dir_cmd, "--report-format") == "json"
    assert "--redact=100" in dir_cmd
    assert _get_flag_value(dir_cmd, "--exit-code") == "2"
    assert "--no-banner" in dir_cmd
    assert "--no-color" in dir_cmd
    assert _get_flag_value(dir_cmd, "--max-target-megabytes") == "1"
    assert dir_cmd[-1] == str(target_dir.resolve())

    assert list(target_dir.iterdir()) == []
    config_path, ignore_path, report_path = observed_temp_paths[0]
    assert not config_path.exists()
    assert not ignore_path.exists()
    assert not report_path.exists()
    assert not config_path.parent.exists()


def test_scan_git_directory_combines_git_and_dir_findings_without_dedup(
    mocker, target_dir
):
    (target_dir / ".git").mkdir()
    mocker.patch(
        "vibeguard.scanners.gitleaks.is_executable_available",
        return_value=True,
    )
    recorded_commands: list[list[str]] = []

    duplicate_finding_git = {
        "RuleID": "generic-api-key",
        "File": "app.py",
        "StartLine": 4,
        "Commit": "abc123",
    }
    history_only_finding = {
        "RuleID": "aws-access-token",
        "File": "old.py",
        "StartLine": 9,
        "Commit": "def456",
    }
    duplicate_finding_dir = {
        "RuleID": "generic-api-key",
        "File": "app.py",
        "StartLine": 4,
        "Commit": "",
    }

    def fake_run(args, **kwargs):
        recorded_commands.append(list(args))
        if args[:2] == ["gitleaks", "version"]:
            return CommandResult(command=tuple(args), returncode=0, stdout="8.21.2")
        if args[0] == "git":
            return CommandResult(command=tuple(args), returncode=0)

        report_path = Path(_get_flag_value(args, "--report-path"))
        if args[1] == "git":
            report_path.write_text(
                json.dumps([duplicate_finding_git, history_only_finding]),
                encoding="utf-8",
            )
            return CommandResult(command=tuple(args), returncode=2)

        report_path.write_text(
            json.dumps([duplicate_finding_dir]),
            encoding="utf-8",
        )
        return CommandResult(command=tuple(args), returncode=2)

    mocker.patch("vibeguard.scanners.gitleaks.run_command", side_effect=fake_run)
    scanner = GitleaksScanner()

    result = scanner.scan(_make_context(target_dir))

    assert result.status is ScannerStatus.SUCCESS
    assert result.error is None
    assert result.raw_findings == (
        duplicate_finding_git,
        history_only_finding,
        duplicate_finding_dir,
    )
    assert [cmd[:2] for cmd in recorded_commands] == [
        ["gitleaks", "version"],
        ["git", "-C"],
        ["gitleaks", "git"],
        ["gitleaks", "dir"],
    ]


def test_scan_does_not_traverse_parent_directories_for_git(mocker, tmp_path):
    (tmp_path / ".git").mkdir()
    subdir = tmp_path / "packages" / "service"
    subdir.mkdir(parents=True)

    mocker.patch(
        "vibeguard.scanners.gitleaks.is_executable_available",
        return_value=True,
    )
    recorded_commands: list[list[str]] = []

    def fake_run(args, **kwargs):
        recorded_commands.append(list(args))
        if args[:2] == ["gitleaks", "version"]:
            return CommandResult(command=tuple(args), returncode=0, stdout="8.21.2")
        report_path = Path(_get_flag_value(args, "--report-path"))
        report_path.write_text("[]", encoding="utf-8")
        return CommandResult(command=tuple(args), returncode=0)

    mocker.patch("vibeguard.scanners.gitleaks.run_command", side_effect=fake_run)

    result = GitleaksScanner().scan(_make_context(subdir))

    assert result.status is ScannerStatus.SUCCESS
    assert [cmd[:2] for cmd in recorded_commands] == [
        ["gitleaks", "version"],
        ["gitleaks", "dir"],
    ]


def test_scan_symlinked_git_entry_skips_git_history_with_warning(
    mocker, target_dir
):
    mocker.patch(
        "vibeguard.scanners.gitleaks.is_executable_available",
        return_value=True,
    )
    git_marker = target_dir.resolve() / ".git"
    orig_lstat = Path.lstat
    symlink_stat = os.stat_result((stat.S_IFLNK | 0o777, 0, 0, 0, 0, 0, 0, 0, 0, 0))

    def fake_lstat(self, *args, **kwargs):
        if self == git_marker:
            return symlink_stat
        return orig_lstat(self, *args, **kwargs)

    mocker.patch.object(Path, "lstat", autospec=True, side_effect=fake_lstat)
    recorded_commands: list[list[str]] = []

    def fake_run(args, **kwargs):
        recorded_commands.append(list(args))
        if args[:2] == ["gitleaks", "version"]:
            return CommandResult(command=tuple(args), returncode=0, stdout="8.21.2")
        report_path = Path(_get_flag_value(args, "--report-path"))
        report_path.write_text("[]", encoding="utf-8")
        return CommandResult(command=tuple(args), returncode=0)

    mocker.patch("vibeguard.scanners.gitleaks.run_command", side_effect=fake_run)

    result = GitleaksScanner().scan(_make_context(target_dir))

    assert result.status is ScannerStatus.SUCCESS
    assert len(result.warnings) == 1
    assert "symlinked .git" in result.warnings[0]
    assert [cmd[:2] for cmd in recorded_commands] == [
        ["gitleaks", "version"],
        ["gitleaks", "dir"],
    ]


def test_scan_valid_git_pointer_file_runs_git_and_dir(mocker, tmp_path):
    repo = tmp_path / "worktree"
    repo.mkdir()
    actual_gitdir = tmp_path / "main_repo" / ".git" / "worktrees" / "wt1"
    actual_gitdir.mkdir(parents=True)
    (repo / ".git").write_text(
        "gitdir: ../main_repo/.git/worktrees/wt1\n",
        encoding="utf-8",
    )

    mocker.patch(
        "vibeguard.scanners.gitleaks.is_executable_available",
        return_value=True,
    )
    recorded_commands: list[list[str]] = []

    def fake_run(args, **kwargs):
        recorded_commands.append(list(args))
        if args[:2] == ["gitleaks", "version"]:
            return CommandResult(command=tuple(args), returncode=0, stdout="8.21.2")
        if args[0] == "git":
            return CommandResult(command=tuple(args), returncode=0)
        report_path = Path(_get_flag_value(args, "--report-path"))
        report_path.write_text("[]", encoding="utf-8")
        return CommandResult(command=tuple(args), returncode=0)

    mocker.patch("vibeguard.scanners.gitleaks.run_command", side_effect=fake_run)

    result = GitleaksScanner().scan(_make_context(repo))

    assert result.status is ScannerStatus.SUCCESS
    assert [cmd[:2] for cmd in recorded_commands] == [
        ["gitleaks", "version"],
        ["git", "-C"],
        ["gitleaks", "git"],
        ["gitleaks", "dir"],
    ]


@pytest.mark.parametrize(
    "pointer_content",
    [
        "gitdir: ./missing_gitdir\n",
        "not a gitdir line\n",
        "gitdir:   \n",
    ],
)
def test_scan_missing_or_invalid_git_pointer_warns_and_runs_dir_only(
    mocker, target_dir, pointer_content
):
    (target_dir / ".git").write_text(pointer_content, encoding="utf-8")
    mocker.patch(
        "vibeguard.scanners.gitleaks.is_executable_available",
        return_value=True,
    )
    recorded_commands: list[list[str]] = []

    def fake_run(args, **kwargs):
        recorded_commands.append(list(args))
        if args[:2] == ["gitleaks", "version"]:
            return CommandResult(command=tuple(args), returncode=0, stdout="8.21.2")
        report_path = Path(_get_flag_value(args, "--report-path"))
        report_path.write_text("[]", encoding="utf-8")
        return CommandResult(command=tuple(args), returncode=0)

    mocker.patch("vibeguard.scanners.gitleaks.run_command", side_effect=fake_run)

    result = GitleaksScanner().scan(_make_context(target_dir))

    assert result.status is ScannerStatus.SUCCESS
    assert len(result.warnings) == 1
    assert "Git history skipped" in result.warnings[0]
    assert [cmd[:2] for cmd in recorded_commands] == [
        ["gitleaks", "version"],
        ["gitleaks", "dir"],
    ]


def test_scan_malformed_git_pointer_null_byte_produces_failed(
    mocker, target_dir
):
    (target_dir / ".git").write_bytes(b"gitdir: ./secret_sub\x00path\n")
    mocker.patch(
        "vibeguard.scanners.gitleaks.is_executable_available",
        return_value=True,
    )
    recorded_commands: list[list[str]] = []

    def fake_run(args, **kwargs):
        recorded_commands.append(list(args))
        if args[:2] == ["gitleaks", "version"]:
            return CommandResult(command=tuple(args), returncode=0, stdout="8.21.2")
        raise AssertionError("Scan should not proceed after malformed gitdir pointer")

    mocker.patch("vibeguard.scanners.gitleaks.run_command", side_effect=fake_run)

    result = GitleaksScanner().scan(_make_context(target_dir))

    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()
    assert result.error == "Malformed .git pointer target path."
    assert "secret_sub" not in result.error
    assert str(target_dir) not in result.error
    assert [cmd[:2] for cmd in recorded_commands] == [["gitleaks", "version"]]


@pytest.mark.parametrize(
    ("exc", "expected_fragment"),
    [
        (PermissionError(13, "Access denied"), "Permission denied"),
        (OSError(5, "I/O error"), "Filesystem error"),
    ],
)
def test_scan_git_pointer_filesystem_error_produces_failed(
    mocker, tmp_path, exc, expected_fragment
):
    repo = tmp_path / "worktree"
    repo.mkdir()
    blocked_target = tmp_path / "blocked_gitdir"
    (repo / ".git").write_text(
        f"gitdir: {blocked_target}\n",
        encoding="utf-8",
    )

    mocker.patch(
        "vibeguard.scanners.gitleaks.is_executable_available",
        return_value=True,
    )
    orig_stat = Path.stat

    def guarded_stat(self, *args, **kwargs):
        if self == blocked_target:
            raise exc
        return orig_stat(self, *args, **kwargs)

    mocker.patch.object(Path, "stat", autospec=True, side_effect=guarded_stat)

    def fake_run(args, **kwargs):
        if args[:2] == ["gitleaks", "version"]:
            return CommandResult(command=tuple(args), returncode=0, stdout="8.21.2")
        raise AssertionError("Scan should not proceed after pointer filesystem error")

    mocker.patch("vibeguard.scanners.gitleaks.run_command", side_effect=fake_run)

    result = GitleaksScanner().scan(_make_context(repo))

    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()
    assert result.error is not None
    assert expected_fragment in result.error


def test_scan_empty_git_repo_skips_git_history_and_runs_dir(
    mocker, target_dir
):
    (target_dir / ".git").mkdir()
    mocker.patch(
        "vibeguard.scanners.gitleaks.is_executable_available",
        return_value=True,
    )
    recorded_commands: list[list[str]] = []

    def fake_run(args, **kwargs):
        recorded_commands.append(list(args))
        if args[:2] == ["gitleaks", "version"]:
            return CommandResult(command=tuple(args), returncode=0, stdout="8.21.2")
        if args[0] == "git":
            return CommandResult(
                command=tuple(args),
                returncode=1,
                stderr="SECRET_OR_STDERR_NOISE",
            )
        report_path = Path(_get_flag_value(args, "--report-path"))
        report_path.write_text(
            json.dumps([{"RuleID": "api-key", "File": ".env"}]),
            encoding="utf-8",
        )
        return CommandResult(command=tuple(args), returncode=2)

    mocker.patch("vibeguard.scanners.gitleaks.run_command", side_effect=fake_run)

    result = GitleaksScanner().scan(_make_context(target_dir))

    assert result.status is ScannerStatus.SUCCESS
    assert result.raw_findings == ({"RuleID": "api-key", "File": ".env"},)
    assert any("no commits yet" in warning for warning in result.warnings)
    assert all("SECRET_OR_STDERR_NOISE" not in w for w in result.warnings)
    assert [cmd[:2] for cmd in recorded_commands] == [
        ["gitleaks", "version"],
        ["git", "-C"],
        ["gitleaks", "dir"],
    ]


def test_scan_fails_when_git_executable_missing_for_git_repo(mocker, target_dir):
    (target_dir / ".git").mkdir()
    mocker.patch(
        "vibeguard.scanners.gitleaks.is_executable_available",
        return_value=True,
    )
    recorded_commands: list[list[str]] = []

    def fake_run(args, **kwargs):
        recorded_commands.append(list(args))
        if args[:2] == ["gitleaks", "version"]:
            return CommandResult(command=tuple(args), returncode=0, stdout="8.21.2")
        return CommandResult(
            command=tuple(args),
            returncode=None,
            missing_executable=True,
            error="Executable not found: git",
        )

    mocker.patch("vibeguard.scanners.gitleaks.run_command", side_effect=fake_run)

    result = GitleaksScanner().scan(_make_context(target_dir))

    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()
    assert result.error is not None
    assert "Git executable not found" in result.error
    assert [cmd[:2] for cmd in recorded_commands] == [
        ["gitleaks", "version"],
        ["git", "-C"],
    ]


def test_scan_fails_on_git_safe_directory_or_exit_128(mocker, target_dir):
    (target_dir / ".git").mkdir()
    mocker.patch(
        "vibeguard.scanners.gitleaks.is_executable_available",
        return_value=True,
    )

    def fake_run(args, **kwargs):
        if args[:2] == ["gitleaks", "version"]:
            return CommandResult(command=tuple(args), returncode=0, stdout="8.21.2")
        if args[0] == "git":
            return CommandResult(
                command=tuple(args),
                returncode=128,
                stderr="fatal: detected dubious ownership in repository",
            )
        raise AssertionError("gitleaks dir must not run when git rev-parse fails")

    mocker.patch("vibeguard.scanners.gitleaks.run_command", side_effect=fake_run)

    result = GitleaksScanner().scan(_make_context(target_dir))

    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()
    assert result.error == "Git repository check failed (exit code 128)."
    assert "dubious ownership" not in result.error


def test_scan_does_not_forward_command_result_error_across_stages(
    mocker, target_dir
):
    (target_dir / ".git").mkdir()
    mocker.patch(
        "vibeguard.scanners.gitleaks.is_executable_available",
        return_value=True,
    )
    leaked_detail = "/sensitive/internal/path RAW_EXCEPTION_DETAIL"

    # Stage 1: version check OS failure
    mocker.patch(
        "vibeguard.scanners.gitleaks.run_command",
        return_value=CommandResult(
            command=("gitleaks", "version"),
            returncode=None,
            error=leaked_detail,
        ),
    )
    version_res = GitleaksScanner().scan(_make_context(target_dir))
    assert version_res.status is ScannerStatus.FAILED
    assert version_res.error == "Failed to execute Gitleaks version check."
    assert leaked_detail not in version_res.error

    # Stage 2: git rev-parse OS failure
    def fake_git_fail(args, **kwargs):
        if args[:2] == ["gitleaks", "version"]:
            return CommandResult(command=tuple(args), returncode=0, stdout="8.21.2")
        return CommandResult(
            command=tuple(args),
            returncode=None,
            error=leaked_detail,
        )

    mocker.patch("vibeguard.scanners.gitleaks.run_command", side_effect=fake_git_fail)
    git_res = GitleaksScanner().scan(_make_context(target_dir))
    assert git_res.status is ScannerStatus.FAILED
    assert git_res.error == "Failed to execute Git repository check."
    assert leaked_detail not in git_res.error

    # Stage 3: gitleaks scan OS failure
    def fake_gitleaks_fail(args, **kwargs):
        if args[:2] == ["gitleaks", "version"]:
            return CommandResult(command=tuple(args), returncode=0, stdout="8.21.2")
        if args[0] == "git":
            return CommandResult(command=tuple(args), returncode=0)
        return CommandResult(
            command=tuple(args),
            returncode=None,
            error=leaked_detail,
        )

    mocker.patch(
        "vibeguard.scanners.gitleaks.run_command",
        side_effect=fake_gitleaks_fail,
    )
    scan_res = GitleaksScanner().scan(_make_context(target_dir))
    assert scan_res.status is ScannerStatus.FAILED
    assert scan_res.error == "Failed to execute Gitleaks git scan."
    assert leaked_detail not in scan_res.error


@pytest.mark.parametrize(
    ("max_file_size", "expected_mb", "expected_warning_fragment"),
    [
        (1_000_000, "1", None),
        (2_000_000, "2", None),
        (2_500_000, "2", "rounded down to --max-target-megabytes 2"),
        (500_000, "1", "below Gitleaks' 1 MB minimum"),
    ],
)
def test_scan_max_file_size_conversion_and_warnings(
    mocker, target_dir, max_file_size, expected_mb, expected_warning_fragment
):
    mocker.patch(
        "vibeguard.scanners.gitleaks.is_executable_available",
        return_value=True,
    )
    seen_mb: list[str] = []

    def fake_run(args, **kwargs):
        if args[:2] == ["gitleaks", "version"]:
            return CommandResult(command=tuple(args), returncode=0, stdout="8.21.2")
        seen_mb.append(_get_flag_value(args, "--max-target-megabytes"))
        report_path = Path(_get_flag_value(args, "--report-path"))
        report_path.write_text("[]", encoding="utf-8")
        return CommandResult(command=tuple(args), returncode=0)

    mocker.patch("vibeguard.scanners.gitleaks.run_command", side_effect=fake_run)

    result = GitleaksScanner().scan(
        _make_context(target_dir, max_file_size=max_file_size)
    )

    assert result.status is ScannerStatus.SUCCESS
    assert seen_mb == [expected_mb]
    if expected_warning_fragment is None:
        assert result.warnings == ()
    else:
        assert len(result.warnings) == 1
        assert expected_warning_fragment in result.warnings[0]
        assert "not exact byte-level enforcement" in result.warnings[0]


def test_scan_preserves_warnings_when_later_stage_fails(mocker, target_dir):
    mocker.patch(
        "vibeguard.scanners.gitleaks.is_executable_available",
        return_value=True,
    )

    def fake_run(args, **kwargs):
        if args[:2] == ["gitleaks", "version"]:
            return CommandResult(command=tuple(args), returncode=0, stdout="8.21.2")
        return CommandResult(
            command=tuple(args),
            returncode=1,
            stderr="SECRET_LEAK_IN_STDERR",
        )

    mocker.patch("vibeguard.scanners.gitleaks.run_command", side_effect=fake_run)

    result = GitleaksScanner().scan(
        _make_context(
            target_dir,
            exclude=[".venv/"],
            max_file_size=500_000,
        )
    )

    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()
    assert result.error == "Gitleaks dir scan failed (exit code 1)."
    assert len(result.warnings) == 2
    assert any("exclude patterns" in warning for warning in result.warnings)
    assert any("1 MB minimum" in warning for warning in result.warnings)


def test_scan_handles_null_json_on_exit_zero(mocker, target_dir):
    mocker.patch(
        "vibeguard.scanners.gitleaks.is_executable_available",
        return_value=True,
    )

    def fake_run(args, **kwargs):
        if args[:2] == ["gitleaks", "version"]:
            return CommandResult(command=tuple(args), returncode=0, stdout="8.21.2")
        report_path = Path(_get_flag_value(args, "--report-path"))
        report_path.write_text("null", encoding="utf-8")
        return CommandResult(command=tuple(args), returncode=0)

    mocker.patch("vibeguard.scanners.gitleaks.run_command", side_effect=fake_run)

    result = GitleaksScanner().scan(_make_context(target_dir))

    assert result.status is ScannerStatus.SUCCESS
    assert result.raw_findings == ()


@pytest.mark.parametrize(
    ("returncode", "report_content"),
    [
        (0, None),
        (0, "{not-valid-json"),
        (0, "{}"),
        (0, '[{"RuleID": "unexpected"}]'),
        (2, None),
        (2, "[]"),
        (2, "null"),
        (2, "{not-valid-json"),
        (2, '["not-a-dict"]'),
        (1, "[]"),
        (1, '[{"RuleID": "should-not-trust"}]'),
        (126, '[{"RuleID": "should-not-trust"}]'),
    ],
)
def test_scan_exit_code_and_report_validation_failures(
    mocker, target_dir, returncode, report_content
):
    mocker.patch(
        "vibeguard.scanners.gitleaks.is_executable_available",
        return_value=True,
    )

    def fake_run(args, **kwargs):
        if args[:2] == ["gitleaks", "version"]:
            return CommandResult(command=tuple(args), returncode=0, stdout="8.21.2")
        if report_content is not None:
            report_path = Path(_get_flag_value(args, "--report-path"))
            report_path.write_text(report_content, encoding="utf-8")
        return CommandResult(
            command=tuple(args),
            returncode=returncode,
            stdout="SECRET_STDOUT",
            stderr="SECRET_STDERR",
        )

    mocker.patch("vibeguard.scanners.gitleaks.run_command", side_effect=fake_run)

    result = GitleaksScanner().scan(_make_context(target_dir))

    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()
    assert result.error is not None
    assert "SECRET_STDOUT" not in result.error
    assert "SECRET_STDERR" not in result.error
    assert "should-not-trust" not in result.error


def test_scan_failure_atomicity_when_dir_fails_after_git_succeeds(
    mocker, target_dir
):
    (target_dir / ".git").mkdir()
    mocker.patch(
        "vibeguard.scanners.gitleaks.is_executable_available",
        return_value=True,
    )
    observed_temp_dirs: list[Path] = []

    def fake_run(args, **kwargs):
        if args[:2] == ["gitleaks", "version"]:
            return CommandResult(command=tuple(args), returncode=0, stdout="8.21.2")
        if args[0] == "git":
            return CommandResult(command=tuple(args), returncode=0)

        report_path = Path(_get_flag_value(args, "--report-path"))
        observed_temp_dirs.append(report_path.parent)
        if args[1] == "git":
            report_path.write_text(
                json.dumps([{"RuleID": "leaked-key"}]),
                encoding="utf-8",
            )
            return CommandResult(command=tuple(args), returncode=2)

        return CommandResult(
            command=tuple(args),
            returncode=None,
            timed_out=True,
            error="Command 'gitleaks' timed out after 10s.",
        )

    mocker.patch("vibeguard.scanners.gitleaks.run_command", side_effect=fake_run)

    result = GitleaksScanner().scan(
        _make_context(target_dir, timeout_seconds=10)
    )

    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()
    assert result.error == "Gitleaks dir scan timed out after 10s."
    assert len(observed_temp_dirs) == 2
    assert not observed_temp_dirs[0].exists()


def test_scan_respects_shared_timeout_budget(mocker, target_dir):
    (target_dir / ".git").mkdir()
    mocker.patch(
        "vibeguard.scanners.gitleaks.is_executable_available",
        return_value=True,
    )
    # Initial deadline at 100.0 (deadline=110.0), version=101.0 (rem=9),
    # git rev-parse=105.0 (rem=5), gitleaks git=110.5 -> exhausted before dir.
    mocker.patch(
        "vibeguard.scanners.gitleaks.time.monotonic",
        side_effect=[100.0, 101.0, 105.0, 110.5],
    )
    seen_timeouts: list[float] = []
    recorded_commands: list[list[str]] = []

    def fake_run(args, **kwargs):
        recorded_commands.append(list(args))
        seen_timeouts.append(kwargs["timeout_seconds"])
        if args[:2] == ["gitleaks", "version"]:
            return CommandResult(command=tuple(args), returncode=0, stdout="8.21.2")
        if args[0] == "git":
            return CommandResult(command=tuple(args), returncode=0)
        report_path = Path(_get_flag_value(args, "--report-path"))
        report_path.write_text("[]", encoding="utf-8")
        return CommandResult(command=tuple(args), returncode=0)

    mocker.patch("vibeguard.scanners.gitleaks.run_command", side_effect=fake_run)

    result = GitleaksScanner().scan(
        _make_context(target_dir, timeout_seconds=10)
    )

    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()
    assert result.error == "Gitleaks scan timed out after 10s."
    assert seen_timeouts == [9.0, 5.0]
    assert [cmd[:2] for cmd in recorded_commands] == [
        ["gitleaks", "version"],
        ["git", "-C"],
    ]


def test_scan_never_leaks_malformed_json_secrets_in_error(mocker, target_dir):
    mocker.patch(
        "vibeguard.scanners.gitleaks.is_executable_available",
        return_value=True,
    )

    def fake_run(args, **kwargs):
        if args[:2] == ["gitleaks", "version"]:
            return CommandResult(command=tuple(args), returncode=0, stdout="8.21.2")
        report_path = Path(_get_flag_value(args, "--report-path"))
        report_path.write_text(
            '[{"Secret": "TOP_SECRET_VALUE_123"}',
            encoding="utf-8",
        )
        return CommandResult(command=tuple(args), returncode=2)

    mocker.patch("vibeguard.scanners.gitleaks.run_command", side_effect=fake_run)

    result = GitleaksScanner().scan(_make_context(target_dir))

    assert result.status is ScannerStatus.FAILED
    assert result.error == "Gitleaks dir produced invalid JSON output."
    assert "TOP_SECRET_VALUE_123" not in result.error