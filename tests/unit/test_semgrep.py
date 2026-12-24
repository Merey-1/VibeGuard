"""Unit tests for the Semgrep SAST scanner adapter."""

import json
import os
import stat
import tempfile
from pathlib import Path
from typing import Any

import pytest

from vibeguard.config import ScanConfig
from vibeguard.models import ScannerStatus
from vibeguard.scanners import semgrep as semgrep_module
from vibeguard.scanners._subprocess import CommandResult
from vibeguard.scanners.base import ScanContext, Scanner
from vibeguard.scanners.semgrep import SemgrepScanner


def _make_context(
    target_path: Path,
    *,
    offline: bool = False,
    timeout_seconds: int = 120,
    exclude: list[str] | None = None,
    max_file_size: int = 1_000_000,
) -> ScanContext:
    config = ScanConfig(
        scanners=["semgrep"],
        offline=offline,
        exclude=exclude or [],
        max_file_size=max_file_size,
    )
    return ScanContext(
        target_path=target_path,
        config=config,
        offline=offline,
        timeout_seconds=timeout_seconds,
    )


def _valid_report(
    *,
    results: list[dict[str, Any]] | None = None,
    errors: list[dict[str, Any]] | None = None,
    scanned: list[str] | None = None,
    skipped: list[dict[str, Any]] | None = None,
    extra_top_level: dict[str, Any] | None = None,
) -> dict[str, Any]:
    paths: dict[str, Any] = {
        "scanned": ["src/app.py"] if scanned is None else scanned,
    }
    if skipped is not None:
        paths["skipped"] = skipped

    payload: dict[str, Any] = {
        "results": [] if results is None else results,
        "errors": [] if errors is None else errors,
        "paths": paths,
    }
    if extra_top_level:
        payload.update(extra_top_level)
    return payload


def _extract_json_output_path(args: list[str]) -> Path:
    idx = args.index("--json-output")
    return Path(args[idx + 1])


def _write_json_report(args: list[str], payload: Any) -> None:
    report_path = _extract_json_output_path(args)
    report_path.write_text(json.dumps(payload), encoding="utf-8")


def _fake_stat_result(mode: int) -> os.stat_result:
    return os.stat_result((mode, 0, 0, 1, 0, 0, 0, 0, 0, 0))


# ---------------------------------------------------------------------------
# Constructor & Protocol tests
# ---------------------------------------------------------------------------


def test_scanner_conforms_to_protocol_and_defaults() -> None:
    scanner = SemgrepScanner()

    assert scanner.name == "semgrep"
    assert callable(scanner.is_available)
    assert callable(scanner.scan)


@pytest.mark.parametrize(
    "bad_executable",
    [
        "",
        "   ",
        "\t\n",
        None,
        123,
        ["semgrep"],
    ],
)
def test_constructor_rejects_invalid_executable(bad_executable: Any) -> None:
    with pytest.raises(ValueError):
        SemgrepScanner(executable=bad_executable)


@pytest.mark.parametrize(
    "bad_local_config",
    [
        "rules.yml",
        123,
        True,
        ["rules.yml"],
    ],
)
def test_constructor_rejects_invalid_local_config_type(
    bad_local_config: Any,
) -> None:
    with pytest.raises(TypeError):
        SemgrepScanner(local_config=bad_local_config)


def test_constructor_accepts_custom_executable_and_path(
    tmp_path: Path,
) -> None:
    cfg = tmp_path / "rules.yml"
    scanner = SemgrepScanner(executable="custom-semgrep", local_config=cfg)
    assert scanner.name == "semgrep"


def test_is_available_delegates_to_subprocess_helper(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []

    def fake_available(executable: str) -> bool:
        calls.append(executable)
        return executable == "custom-semgrep"

    monkeypatch.setattr(
        semgrep_module, "is_executable_available", fake_available
    )

    assert SemgrepScanner("custom-semgrep").is_available() is True
    assert SemgrepScanner("missing-semgrep").is_available() is False
    assert calls == ["custom-semgrep", "missing-semgrep"]


# ---------------------------------------------------------------------------
# Target & local_config validation tests
# ---------------------------------------------------------------------------


def test_scan_fails_when_target_does_not_exist(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    missing = tmp_path / "does-not-exist"
    monkeypatch.setattr(
        semgrep_module,
        "run_command",
        lambda *a, **kw: pytest.fail("run_command should not be called"),
    )

    result = SemgrepScanner().scan(_make_context(missing))
    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()
    assert result.error is not None
    assert str(missing) not in result.error


def test_scan_fails_when_target_is_a_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target_file = tmp_path / "file.py"
    target_file.write_text("print('hi')\n", encoding="utf-8")
    monkeypatch.setattr(
        semgrep_module,
        "run_command",
        lambda *a, **kw: pytest.fail("run_command should not be called"),
    )

    result = SemgrepScanner().scan(_make_context(target_file))
    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()
    assert result.error is not None


def test_scan_fails_when_target_stat_raises_permission_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    original_stat = Path.stat

    def fake_stat(self: Path, *args: Any, **kwargs: Any) -> os.stat_result:
        if self == target:
            raise PermissionError("secret/internal/path")
        return original_stat(self, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", fake_stat)
    result = SemgrepScanner().scan(_make_context(target))

    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()
    assert result.error is not None
    assert "secret/internal/path" not in result.error


def test_local_config_missing_fails(tmp_path: Path) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    missing_cfg = tmp_path / "missing.yml"

    result = SemgrepScanner(local_config=missing_cfg).scan(
        _make_context(target)
    )
    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()
    assert result.error is not None
    assert str(missing_cfg) not in result.error


def test_local_config_symlink_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    cfg = tmp_path / "rules.yml"
    cfg.write_text("rules: []\n", encoding="utf-8")
    original_lstat = Path.lstat

    def fake_lstat(self: Path) -> os.stat_result:
        if self == cfg:
            return _fake_stat_result(stat.S_IFLNK | 0o777)
        return original_lstat(self)

    monkeypatch.setattr(Path, "lstat", fake_lstat)
    monkeypatch.setattr(
        semgrep_module,
        "run_command",
        lambda *a, **kw: pytest.fail("run_command should not be called"),
    )

    result = SemgrepScanner(local_config=cfg).scan(_make_context(target))
    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()
    assert result.error is not None
    assert "symlink" in result.error.lower()


def test_local_config_equal_inside_or_ancestor_of_target_rejected(
    tmp_path: Path,
) -> None:
    parent = tmp_path / "workspace"
    parent.mkdir()
    target = parent / "repo"
    target.mkdir()
    inside_file = target / "semgrep.yml"
    inside_file.write_text("rules: []\n", encoding="utf-8")
    inside_dir = target / "rules"
    inside_dir.mkdir()

    for bad_cfg in (target, inside_file, inside_dir, parent):
        result = SemgrepScanner(local_config=bad_cfg).scan(
            _make_context(target)
        )
        assert result.status is ScannerStatus.FAILED
        assert result.raw_findings == ()
        assert result.error is not None


def test_local_config_resolving_through_symlink_into_target_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    inside = target / "evil.yml"
    inside.write_text("rules: []\n", encoding="utf-8")

    external_entry = tmp_path / "via-parent-symlink" / "rules.yml"
    external_entry.parent.mkdir()
    external_entry.write_text("rules: []\n", encoding="utf-8")

    original_resolve = Path.resolve

    def fake_resolve(
        self: Path, strict: bool = False
    ) -> Path:
        if self == external_entry:
            return original_resolve(inside, strict=strict)
        return original_resolve(self, strict=strict)

    monkeypatch.setattr(Path, "resolve", fake_resolve)

    result = SemgrepScanner(local_config=external_entry).scan(
        _make_context(target)
    )
    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()


def test_local_config_non_regular_non_directory_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    cfg = tmp_path / "fifo-rules"
    cfg.write_text("", encoding="utf-8")
    resolved_cfg = cfg.resolve(strict=True)
    original_stat = Path.stat

    def fake_stat(self: Path, *args: Any, **kwargs: Any) -> os.stat_result:
        if self == resolved_cfg:
            return _fake_stat_result(stat.S_IFIFO | 0o600)
        return original_stat(self, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", fake_stat)

    result = SemgrepScanner(local_config=cfg).scan(_make_context(target))
    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()


# ---------------------------------------------------------------------------
# Offline mode & validation order tests
# ---------------------------------------------------------------------------


def test_offline_without_local_config_returns_skipped_without_subprocess(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    # Even if .semgrepignore exists and semgrep is unavailable, SKIPPED wins
    # before availability/ignore checks once target & local_config validate.
    (target / ".semgrepignore").write_text("*\n", encoding="utf-8")

    monkeypatch.setattr(
        semgrep_module,
        "is_executable_available",
        lambda _exe: pytest.fail("is_available should not be called"),
    )
    monkeypatch.setattr(
        semgrep_module,
        "run_command",
        lambda *a, **kw: pytest.fail("run_command should not be called"),
    )

    result = SemgrepScanner().scan(_make_context(target, offline=True))
    assert result.status is ScannerStatus.SKIPPED
    assert result.error is None
    assert result.raw_findings == ()
    assert len(result.warnings) == 1
    assert "offline" in result.warnings[0].lower()


def test_offline_without_local_config_still_validates_target_first(
    tmp_path: Path,
) -> None:
    missing = tmp_path / "missing-repo"
    result = SemgrepScanner().scan(_make_context(missing, offline=True))
    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()
    assert result.error is not None


def test_offline_with_local_config_runs_and_emits_network_warning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    cfg_dir = tmp_path / "rules-dir"
    cfg_dir.mkdir()
    (cfg_dir / "rule.yml").write_text("rules: []\n", encoding="utf-8")

    seen_commands: list[list[str]] = []

    monkeypatch.setattr(
        semgrep_module, "is_executable_available", lambda _exe: True
    )

    def fake_run(args: Any, **kwargs: Any) -> CommandResult:
        cmd = list(args)
        seen_commands.append(cmd)
        if cmd[1] == "--version":
            return CommandResult(tuple(cmd), 0, stdout="1.95.0\n")
        _write_json_report(cmd, _valid_report())
        return CommandResult(tuple(cmd), 0)

    monkeypatch.setattr(semgrep_module, "run_command", fake_run)

    result = SemgrepScanner(local_config=cfg_dir).scan(
        _make_context(target, offline=True)
    )
    assert result.status is ScannerStatus.SUCCESS
    assert result.error is None
    assert result.raw_findings == ()
    assert len(seen_commands) == 2

    scan_cmd = seen_commands[1]
    cfg_idx = scan_cmd.index("--config")
    assert scan_cmd[cfg_idx + 1] == str(cfg_dir.resolve(strict=True))
    assert "auto" not in scan_cmd
    assert any(
        "remote resources" in w.lower() and "network isolation" in w.lower()
        for w in result.warnings
    )
    assert any(".semgrepignore" in w for w in result.warnings)


# ---------------------------------------------------------------------------
# .semgrepignore protection & warning ordering tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["file", "dir", "symlink"])
def test_repo_semgrepignore_fails_closed_without_modifying_or_running(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    ignore_entry = target / ".semgrepignore"

    if kind == "file":
        ignore_entry.write_text("*.py\n", encoding="utf-8")
    elif kind == "dir":
        ignore_entry.mkdir()
    else:
        ignore_entry.write_text("*.py\n", encoding="utf-8")
        original_lstat = Path.lstat

        def fake_lstat(self: Path) -> os.stat_result:
            if self == ignore_entry:
                return _fake_stat_result(stat.S_IFLNK | 0o777)
            return original_lstat(self)

        monkeypatch.setattr(Path, "lstat", fake_lstat)

    monkeypatch.setattr(
        semgrep_module,
        "is_executable_available",
        lambda _exe: pytest.fail("is_available should not be called"),
    )
    monkeypatch.setattr(
        semgrep_module,
        "run_command",
        lambda *a, **kw: pytest.fail("run_command should not be called"),
    )

    result = SemgrepScanner().scan(_make_context(target))
    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()
    assert result.error is not None
    assert ".semgrepignore" in result.error
    assert result.warnings == ()
    assert ignore_entry.exists()


def test_repo_semgrepignore_lstat_errors_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    ignore_entry = target / ".semgrepignore"
    original_lstat = Path.lstat

    for exc in (
        PermissionError("denied /secret/path"),
        OSError("io error /secret/path"),
    ):

        def fake_lstat(
            self: Path, _exc: BaseException = exc
        ) -> os.stat_result:
            if self == ignore_entry:
                raise _exc
            return original_lstat(self)

        monkeypatch.setattr(Path, "lstat", fake_lstat)
        result = SemgrepScanner().scan(_make_context(target))
        assert result.status is ScannerStatus.FAILED
        assert result.raw_findings == ()
        assert result.error is not None
        assert "/secret/path" not in result.error


def test_semgrepignore_warning_added_before_executable_and_version_checks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "repo"
    target.mkdir()

    monkeypatch.setattr(
        semgrep_module, "is_executable_available", lambda _exe: False
    )
    monkeypatch.setattr(
        semgrep_module,
        "run_command",
        lambda *a, **kw: pytest.fail("run_command should not be called"),
    )

    result = SemgrepScanner().scan(_make_context(target))
    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()
    assert any(
        "target root .semgrepignore" in w and "ancestor" in w
        for w in result.warnings
    )


# ---------------------------------------------------------------------------
# Version detection tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "version_stdout",
    [
        "1.90.0\n",
        "1.106.0\n",
        "v1.100.0+build1\n",
        "semgrep 1.92.0\n",
        "  SEMGREP   v1.95.2+ci.42 \r\n",
    ],
)
def test_version_parsing_accepts_valid_formats(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, version_stdout: str
) -> None:
    target = tmp_path / "repo"
    target.mkdir()

    monkeypatch.setattr(
        semgrep_module, "is_executable_available", lambda _exe: True
    )

    def fake_run(args: Any, **kwargs: Any) -> CommandResult:
        cmd = list(args)
        if cmd[1] == "--version":
            return CommandResult(tuple(cmd), 0, stdout=version_stdout)
        _write_json_report(cmd, _valid_report())
        return CommandResult(tuple(cmd), 0)

    monkeypatch.setattr(semgrep_module, "run_command", fake_run)

    result = SemgrepScanner().scan(_make_context(target))
    assert result.status is ScannerStatus.SUCCESS


@pytest.mark.parametrize(
    "bad_stdout",
    [
        "",
        "   \n",
        "1.89.9\n",
        "0.99.0\n",
        "1.90.0-rc1\n",
        "1.90.0-alpha.1+build1\n",
        "1.90.0rc1\n",
        "1.90\n",
        "semgrep version 1.92.0\n",
        "semgrep 1.92.0 extra\n",
        "foo 1.92.0\n",
        "1.92.0\nwarning: upgrade available\n",
        "semgrep\n1.92.0\n",
        "v1.100.0+\n",
    ],
)
def test_version_parsing_rejects_invalid_or_old_versions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad_stdout: str
) -> None:
    target = tmp_path / "repo"
    target.mkdir()

    monkeypatch.setattr(
        semgrep_module, "is_executable_available", lambda _exe: True
    )

    def fake_run(args: Any, **kwargs: Any) -> CommandResult:
        cmd = list(args)
        if cmd[1] == "--version":
            return CommandResult(tuple(cmd), 0, stdout=bad_stdout)
        pytest.fail("semgrep scan should not run on invalid version")

    monkeypatch.setattr(semgrep_module, "run_command", fake_run)

    result = SemgrepScanner().scan(_make_context(target))
    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()
    assert result.error is not None
    assert "upgrade available" not in result.error
    assert any("target root .semgrepignore" in w for w in result.warnings)


@pytest.mark.parametrize(
    "cmd_result",
    [
        CommandResult(
            ("semgrep", "--version"),
            None,
            missing_executable=True,
            error="RAW_INTERNAL_PATH_EXPOSED",
        ),
        CommandResult(
            ("semgrep", "--version"),
            None,
            timed_out=True,
            error="RAW_TIMEOUT_EXPOSED",
        ),
        CommandResult(
            ("semgrep", "--version"),
            None,
            error="Permission denied: /sensitive/binary",
        ),
        CommandResult(
            ("semgrep", "--version"),
            0,
            stdout="1.95.0\n",
            error="Unexpected wrapper error /secret",
        ),
        CommandResult(("semgrep", "--version"), None),
        CommandResult(
            ("semgrep", "--version"),
            2,
            stderr="RAW_STDERR_SECRET",
        ),
    ],
)
def test_version_subprocess_errors_fail_and_sanitize(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    cmd_result: CommandResult,
) -> None:
    target = tmp_path / "repo"
    target.mkdir()

    monkeypatch.setattr(
        semgrep_module, "is_executable_available", lambda _exe: True
    )
    monkeypatch.setattr(
        semgrep_module, "run_command", lambda *a, **kw: cmd_result
    )

    result = SemgrepScanner().scan(_make_context(target))
    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()
    assert result.error is not None
    for sensitive in (
        "RAW_INTERNAL_PATH_EXPOSED",
        "RAW_TIMEOUT_EXPOSED",
        "/sensitive/binary",
        "/secret",
        "RAW_STDERR_SECRET",
    ):
        assert sensitive not in result.error
        assert all(sensitive not in w for w in result.warnings)


# ---------------------------------------------------------------------------
# Command construction, env, excludes, and timeout budget tests
# ---------------------------------------------------------------------------


def test_online_command_args_env_excludes_and_max_target_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    resolved_target = target.resolve(strict=True)

    recorded_calls: list[tuple[list[str], Any, Any]] = []

    monkeypatch.setattr(
        semgrep_module, "is_executable_available", lambda _exe: True
    )

    def fake_run(
        args: Any, *, timeout_seconds: float = 120, env: Any = None, **kw: Any
    ) -> CommandResult:
        cmd = list(args)
        recorded_calls.append((cmd, timeout_seconds, env))
        if cmd[1] == "--version":
            return CommandResult(tuple(cmd), 0, stdout="1.95.0\n")
        _write_json_report(
            cmd,
            _valid_report(
                results=[{"check_id": "python.lang.eval", "path": "a.py"}],
                extra_top_level={
                    "version": "1.95.0",
                    "time": {},
                    "skipped_rules": [],
                    "interfile_languages_used": [],
                },
            ),
        )
        return CommandResult(tuple(cmd), 0)

    monkeypatch.setattr(semgrep_module, "run_command", fake_run)

    ctx = _make_context(
        target,
        exclude=["  tests/**  ", "", "   ", "*.min.js"],
        max_file_size=524_288,
        timeout_seconds=90,
    )
    result = SemgrepScanner(executable="semgrep-bin").scan(ctx)

    assert result.status is ScannerStatus.SUCCESS
    assert result.error is None
    assert result.raw_findings == (
        {"check_id": "python.lang.eval", "path": "a.py"},
    )
    assert any("blank exclude" in w.lower() for w in result.warnings)

    assert len(recorded_calls) == 2
    ver_cmd, ver_timeout, ver_env = recorded_calls[0]
    scan_cmd, scan_timeout, scan_env = recorded_calls[1]

    assert ver_cmd == ["semgrep-bin", "--version"]
    assert ver_env == {
        "SEMGREP_SEND_METRICS": "off",
        "SEMGREP_ENABLE_VERSION_CHECK": "0",
    }
    assert scan_env == ver_env
    assert 0 < ver_timeout <= 90
    assert 0 < scan_timeout <= 90

    report_path = _extract_json_output_path(scan_cmd)
    assert not report_path.is_relative_to(resolved_target)
    assert scan_cmd == [
        "semgrep-bin",
        "scan",
        "--config",
        "auto",
        "--json-output",
        str(report_path),
        "--metrics=off",
        "--disable-version-check",
        "--disable-nosem",
        "--no-git-ignore",
        "--no-suppress-errors",
        "--quiet",
        "--max-target-bytes",
        "524288",
        "--exclude=tests/**",
        "--exclude=*.min.js",
        str(resolved_target),
    ]
    assert "--error" not in scan_cmd


def test_timeout_budget_shared_across_version_and_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "repo"
    target.mkdir()

    # Simulate monotonic clock jumping past deadline during version check.
    times = iter([100.0, 101.0, 115.0])
    monkeypatch.setattr(semgrep_module.time, "monotonic", lambda: next(times))
    monkeypatch.setattr(
        semgrep_module, "is_executable_available", lambda _exe: True
    )

    calls: list[list[str]] = []

    def fake_run(args: Any, **kwargs: Any) -> CommandResult:
        cmd = list(args)
        calls.append(cmd)
        if cmd[1] == "--version":
            assert kwargs["timeout_seconds"] == pytest.approx(9.0)
            return CommandResult(tuple(cmd), 0, stdout="1.95.0\n")
        pytest.fail("semgrep scan must not launch once budget is exhausted")

    monkeypatch.setattr(semgrep_module, "run_command", fake_run)

    result = SemgrepScanner().scan(_make_context(target, timeout_seconds=10))
    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()
    assert result.error is not None
    assert "10s" in result.error
    assert len(calls) == 1


def test_timeout_budget_exhausted_before_version_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "repo"
    target.mkdir()

    times = iter([100.0, 120.0])
    monkeypatch.setattr(semgrep_module.time, "monotonic", lambda: next(times))
    monkeypatch.setattr(
        semgrep_module, "is_executable_available", lambda _exe: True
    )
    monkeypatch.setattr(
        semgrep_module,
        "run_command",
        lambda *a, **kw: pytest.fail("no subprocess should launch"),
    )

    result = SemgrepScanner().scan(_make_context(target, timeout_seconds=5))
    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()
    assert result.error is not None
    assert "5s" in result.error


# ---------------------------------------------------------------------------
# Main scan exit handling & sanitization tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("exit_code", [1, 2, 7])
def test_nonzero_exit_ignores_report_and_returns_empty_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, exit_code: int
) -> None:
    target = tmp_path / "repo"
    target.mkdir()

    monkeypatch.setattr(
        semgrep_module, "is_executable_available", lambda _exe: True
    )

    def fake_run(args: Any, **kwargs: Any) -> CommandResult:
        cmd = list(args)
        if cmd[1] == "--version":
            return CommandResult(tuple(cmd), 0, stdout="1.95.0\n")
        _write_json_report(
            cmd,
            _valid_report(results=[{"check_id": "partial.finding"}]),
        )
        return CommandResult(
            tuple(cmd),
            exit_code,
            stdout="SECRET_TOKEN_123",
            stderr="SENSITIVE_TRACEBACK",
        )

    monkeypatch.setattr(semgrep_module, "run_command", fake_run)

    result = SemgrepScanner().scan(_make_context(target))
    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()
    assert result.error is not None
    assert f"exit code {exit_code}" in result.error
    assert "SECRET_TOKEN_123" not in result.error
    assert "SENSITIVE_TRACEBACK" not in result.error


@pytest.mark.parametrize(
    "scan_cmd_result",
    [
        CommandResult(
            ("semgrep", "scan"),
            None,
            missing_executable=True,
            error="RAW_MISSING",
        ),
        CommandResult(
            ("semgrep", "scan"),
            None,
            timed_out=True,
            error="RAW_TIMEOUT",
        ),
        CommandResult(
            ("semgrep", "scan"),
            None,
            error="RAW_OS_ERROR_PATH",
        ),
        CommandResult(
            ("semgrep", "scan"),
            0,
            error="RAW_WRAPPER_ERROR",
        ),
        CommandResult(("semgrep", "scan"), None),
    ],
)
def test_scan_subprocess_errors_fail_and_sanitize(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    scan_cmd_result: CommandResult,
) -> None:
    target = tmp_path / "repo"
    target.mkdir()

    monkeypatch.setattr(
        semgrep_module, "is_executable_available", lambda _exe: True
    )

    def fake_run(args: Any, **kwargs: Any) -> CommandResult:
        cmd = list(args)
        if cmd[1] == "--version":
            return CommandResult(tuple(cmd), 0, stdout="1.95.0\n")
        return scan_cmd_result

    monkeypatch.setattr(semgrep_module, "run_command", fake_run)

    result = SemgrepScanner().scan(_make_context(target))
    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()
    assert result.error is not None
    for secret in (
        "RAW_MISSING",
        "RAW_TIMEOUT",
        "RAW_OS_ERROR_PATH",
        "RAW_WRAPPER_ERROR",
    ):
        assert secret not in result.error


# ---------------------------------------------------------------------------
# Report file, JSON parsing, and top-level validation tests
# ---------------------------------------------------------------------------


def _run_with_report_writer(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    writer: Any,
) -> Any:
    target = tmp_path / "repo"
    target.mkdir(exist_ok=True)
    monkeypatch.setattr(
        semgrep_module, "is_executable_available", lambda _exe: True
    )

    def fake_run(args: Any, **kwargs: Any) -> CommandResult:
        cmd = list(args)
        if cmd[1] == "--version":
            return CommandResult(tuple(cmd), 0, stdout="1.95.0\n")
        writer(_extract_json_output_path(cmd))
        return CommandResult(tuple(cmd), 0)

    monkeypatch.setattr(semgrep_module, "run_command", fake_run)
    return SemgrepScanner().scan(_make_context(target))


def test_missing_report_file_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = _run_with_report_writer(tmp_path, monkeypatch, lambda _p: None)
    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()


def test_non_regular_report_path_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = _run_with_report_writer(
        tmp_path, monkeypatch, lambda p: p.mkdir()
    )
    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()


def test_invalid_utf8_report_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = _run_with_report_writer(
        tmp_path, monkeypatch, lambda p: p.write_bytes(b"\xff\xfe\xfd")
    )
    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()


@pytest.mark.parametrize(
    "raw_json",
    [
        "{invalid",
        '{"results": [], "errors": [], "paths": {"scanned": []}, "x": NaN}',
        '{"results": [], "errors": [], "paths": {"scanned": []}, "x": Infinity}',
        '{"results": [], "errors": [], "paths": {"scanned": []}, "x": -Infinity}',
    ],
)
def test_invalid_json_and_nonstandard_constants_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, raw_json: str
) -> None:
    result = _run_with_report_writer(
        tmp_path, monkeypatch, lambda p: p.write_text(raw_json, encoding="utf-8")
    )
    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()


@pytest.mark.parametrize(
    "bad_payload",
    [
        [],
        "ok",
        123,
        {},
        {"results": [], "errors": []},
        {"results": [], "paths": {"scanned": ["a.py"]}},
        {"errors": [], "paths": {"scanned": ["a.py"]}},
        {"results": {}, "errors": [], "paths": {"scanned": ["a.py"]}},
        {"results": ["not-dict"], "errors": [], "paths": {"scanned": ["a.py"]}},
        {"results": [], "errors": {}, "paths": {"scanned": ["a.py"]}},
        {"results": [], "errors": [], "paths": []},
        {"results": [], "errors": [], "paths": {}},
        {"results": [], "errors": [], "paths": {"scanned": "a.py"}},
        {"results": [], "errors": [], "paths": {"scanned": [123]}},
        {
            "results": [],
            "errors": [],
            "paths": {"scanned": ["a.py"], "skipped": None},
        },
        {
            "results": [],
            "errors": [],
            "paths": {"scanned": ["a.py"], "skipped": ["a.py"]},
        },
    ],
)
def test_malformed_top_level_and_paths_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad_payload: Any
) -> None:
    result = _run_with_report_writer(
        tmp_path,
        monkeypatch,
        lambda p: p.write_text(json.dumps(bad_payload), encoding="utf-8"),
    )
    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()


# ---------------------------------------------------------------------------
# CliError & error_type validation tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "error_type",
    [
        "Lexical error",
        "Syntax error",
        "Other syntax error",
        "AST builder error",
        "Rule parse error",
        "SemgrepWarning",
        "SemgrepError",
        "InvalidRuleSchemaError",
        "UnknownLanguageError",
        "Invalid YAML",
        "Internal matching error",
        "Semgrep match found",
        "Too many matches",
        "Fatal error",
        "Timeout",
        "Out of memory",
        "Fixpoint timeout",
        "Stack overflow",
        "Timeout during interfile analysis",
        "OOM during interfile analysis",
        "Missing plugin",
        "Pattern parse error",
        "Incompatible rule",
    ],
)
def test_all_accepted_string_error_types(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error_type: str
) -> None:
    payload = _valid_report(
        errors=[
            {
                "code": 2,
                "level": "warn",
                "type": error_type,
                "message": "RAW_SENSITIVE_SNIPPET",
                "extra_field": "allowed",
            }
        ],
    )
    result = _run_with_report_writer(
        tmp_path,
        monkeypatch,
        lambda p: p.write_text(json.dumps(payload), encoding="utf-8"),
    )
    assert result.status is ScannerStatus.SUCCESS
    assert any("1 non-fatal warning(s)" in w for w in result.warnings)
    assert all("RAW_SENSITIVE_SNIPPET" not in w for w in result.warnings)


@pytest.mark.parametrize(
    "error_type",
    [
        ["PatternParseError", []],
        ["PatternParseError", ["rules", "0", "pattern"]],
        [
            "PartialParsing",
            [
                {
                    "path": "src/app.py",
                    "start": {"line": 1, "col": 1},
                    "end": {"line": 1, "col": 10, "offset": -1},
                },
                {
                    "path": "src/other.py",
                    "start": {"line": 0, "col": 0, "offset": 0, "extra": 1},
                    "end": {"line": 2, "col": 4, "offset": 25},
                    "extra_loc": True,
                },
            ],
        ],
        [
            "IncompatibleRule",
            {"rule_id": "r.1", "this_version": "1.95.0"},
        ],
        [
            "IncompatibleRule",
            {
                "rule_id": "r.2",
                "this_version": "1.95.0",
                "min_version": "1.90.0",
                "max_version": "2.0.0",
                "extra": "ok",
            },
        ],
        ["DependencyResolutionError", "UnsupportedManifest"],
        ["DependencyResolutionError", ["MissingRequirement", "poetry"]],
        [
            "DependencyResolutionError",
            [
                "ResolutionCmdFailed",
                {"command": "pip", "message": "failed", "extra": 1},
            ],
        ],
        ["DependencyResolutionError", ["ParseDependenciesFailed", "bad lock"]],
        [
            "DependencyResolutionError",
            [
                "IncompleteDependencyResolution",
                {"command": "npm", "message": "partial", "extra": True},
            ],
        ],
        [
            "DependencyResolutionError",
            [
                "ResourceInaccessible",
                {
                    "command": "pip",
                    "message": "403",
                    "registry_url": "None",
                    "extra": "ok",
                },
            ],
        ],
        [
            "DependencyResolutionError",
            [
                "ResourceInaccessible",
                {
                    "command": "pip",
                    "message": "403",
                    "registry_url": ["Some", "https://pypi.org/simple"],
                },
            ],
        ],
    ],
)
def test_all_accepted_tagged_array_error_types(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error_type: Any
) -> None:
    payload = _valid_report(
        errors=[{"code": 3, "level": "info", "type": error_type}]
    )
    result = _run_with_report_writer(
        tmp_path,
        monkeypatch,
        lambda p: p.write_text(json.dumps(payload), encoding="utf-8"),
    )
    assert result.status is ScannerStatus.SUCCESS
    assert any("1 informational message(s)" in w for w in result.warnings)


@pytest.mark.parametrize(
    "parser_name",
    [
        "gemfile_lock",
        "go_mod",
        "go_sum",
        "gradle_lockfile",
        "gradle_build",
        "jsondoc",
        "pipfile",
        "pnpm_lock",
        "poetry_lock",
        "pyproject_toml",
        "requirements",
        "yarn_1",
        "yarn_2",
        "pomtree",
        "cargo",
        "composer_lock",
        "pubspec_lock",
        "package_swift",
        "podfile_lock",
        "package_resolved",
        "mix_lock",
    ],
)
def test_all_accepted_sca_parser_names(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, parser_name: str
) -> None:
    payload = _valid_report(
        errors=[
            {
                "code": 2,
                "level": "warn",
                "type": [
                    "DependencyResolutionError",
                    ["ScaParseError", parser_name],
                ],
            }
        ]
    )
    result = _run_with_report_writer(
        tmp_path,
        monkeypatch,
        lambda p: p.write_text(json.dumps(payload), encoding="utf-8"),
    )
    assert result.status is ScannerStatus.SUCCESS


@pytest.mark.parametrize(
    "bad_error",
    [
        "not-a-dict",
        {},
        {"level": "warn", "type": "SemgrepWarning"},
        {"code": 1, "type": "SemgrepWarning"},
        {"code": 1, "level": "warn"},
        # Booleans where integers are expected
        {"code": True, "level": "warn", "type": "SemgrepWarning"},
        {"code": False, "level": "warn", "type": "SemgrepWarning"},
        {"code": "1", "level": "warn", "type": "SemgrepWarning"},
        {"code": 1.0, "level": "warn", "type": "SemgrepWarning"},
        # Invalid level
        {"code": 1, "level": "fatal", "type": "SemgrepWarning"},
        {"code": 1, "level": "WARN", "type": "SemgrepWarning"},
        {"code": 1, "level": 1, "type": "SemgrepWarning"},
        # Invalid error_type top-level shapes & unknown tags
        {"code": 1, "level": "warn", "type": 123},
        {"code": 1, "level": "warn", "type": {}},
        {"code": 1, "level": "warn", "type": "UnknownError"},
        {"code": 1, "level": "warn", "type": []},
        {"code": 1, "level": "warn", "type": ["PatternParseError"]},
        {
            "code": 1,
            "level": "warn",
            "type": ["PatternParseError", ["a"], "extra"],
        },
        {"code": 1, "level": "warn", "type": ["UnknownTag", "x"]},
        {"code": 1, "level": "warn", "type": [123, "x"]},
        # Invalid PatternParseError
        {"code": 1, "level": "warn", "type": ["PatternParseError", "rules"]},
        {"code": 1, "level": "warn", "type": ["PatternParseError", [1]]},
        # Invalid PartialParsing / location / position
        {"code": 1, "level": "warn", "type": ["PartialParsing", {}]},
        {"code": 1, "level": "warn", "type": ["PartialParsing", ["a.py"]]},
        {
            "code": 1,
            "level": "warn",
            "type": [
                "PartialParsing",
                [{"start": {"line": 1, "col": 1}, "end": {"line": 1, "col": 2}}],
            ],
        },
        {
            "code": 1,
            "level": "warn",
            "type": [
                "PartialParsing",
                [
                    {
                        "path": 123,
                        "start": {"line": 1, "col": 1},
                        "end": {"line": 1, "col": 2},
                    }
                ],
            ],
        },
        {
            "code": 1,
            "level": "warn",
            "type": [
                "PartialParsing",
                [
                    {
                        "path": "a.py",
                        "start": {"line": True, "col": 1},
                        "end": {"line": 1, "col": 2},
                    }
                ],
            ],
        },
        {
            "code": 1,
            "level": "warn",
            "type": [
                "PartialParsing",
                [
                    {
                        "path": "a.py",
                        "start": {"line": 1, "col": False},
                        "end": {"line": 1, "col": 2},
                    }
                ],
            ],
        },
        {
            "code": 1,
            "level": "warn",
            "type": [
                "PartialParsing",
                [
                    {
                        "path": "a.py",
                        "start": {"line": 1, "col": 1, "offset": True},
                        "end": {"line": 1, "col": 2},
                    }
                ],
            ],
        },
        {
            "code": 1,
            "level": "warn",
            "type": [
                "PartialParsing",
                [
                    {
                        "path": "a.py",
                        "start": {"line": 1},
                        "end": {"line": 1, "col": 2},
                    }
                ],
            ],
        },
        {
            "code": 1,
            "level": "warn",
            "type": [
                "PartialParsing",
                [
                    {
                        "path": "a.py",
                        "start": {"line": 1, "col": 1},
                        "end": "bad",
                    }
                ],
            ],
        },
        # Invalid IncompatibleRule
        {"code": 1, "level": "warn", "type": ["IncompatibleRule", []]},
        {
            "code": 1,
            "level": "warn",
            "type": ["IncompatibleRule", {"rule_id": "r"}],
        },
        {
            "code": 1,
            "level": "warn",
            "type": ["IncompatibleRule", {"this_version": "1.90.0"}],
        },
        {
            "code": 1,
            "level": "warn",
            "type": [
                "IncompatibleRule",
                {"rule_id": "r", "this_version": "1.90.0", "min_version": 1},
            ],
        },
        {
            "code": 1,
            "level": "warn",
            "type": [
                "IncompatibleRule",
                {"rule_id": "r", "this_version": "1.90.0", "max_version": None},
            ],
        },
        # Invalid DependencyResolutionError
        {
            "code": 1,
            "level": "warn",
            "type": ["DependencyResolutionError", "OtherManifest"],
        },
        {
            "code": 1,
            "level": "warn",
            "type": ["DependencyResolutionError", ["UnsupportedManifest"]],
        },
        {
            "code": 1,
            "level": "warn",
            "type": ["DependencyResolutionError", ["MissingRequirement", 1]],
        },
        {
            "code": 1,
            "level": "warn",
            "type": [
                "DependencyResolutionError",
                ["ParseDependenciesFailed", None],
            ],
        },
        {
            "code": 1,
            "level": "warn",
            "type": [
                "DependencyResolutionError",
                ["ResolutionCmdFailed", {"command": "pip"}],
            ],
        },
        {
            "code": 1,
            "level": "warn",
            "type": [
                "DependencyResolutionError",
                [
                    "IncompleteDependencyResolution",
                    {"command": "npm", "message": 42},
                ],
            ],
        },
        {
            "code": 1,
            "level": "warn",
            "type": [
                "DependencyResolutionError",
                ["ScaParseError", "unknown_parser"],
            ],
        },
        {
            "code": 1,
            "level": "warn",
            "type": [
                "DependencyResolutionError",
                ["ScaParseError", "Gemfile_lock"],
            ],
        },
        {
            "code": 1,
            "level": "warn",
            "type": [
                "DependencyResolutionError",
                ["ScaParseError", 123],
            ],
        },
        {
            "code": 1,
            "level": "warn",
            "type": [
                "DependencyResolutionError",
                ["ResourceInaccessible", {"command": "pip", "message": "403"}],
            ],
        },
        {
            "code": 1,
            "level": "warn",
            "type": [
                "DependencyResolutionError",
                [
                    "ResourceInaccessible",
                    {"command": "pip", "message": "403", "registry_url": None},
                ],
            ],
        },
        {
            "code": 1,
            "level": "warn",
            "type": [
                "DependencyResolutionError",
                [
                    "ResourceInaccessible",
                    {
                        "command": "pip",
                        "message": "403",
                        "registry_url": ["Some"],
                    },
                ],
            ],
        },
        {
            "code": 1,
            "level": "warn",
            "type": [
                "DependencyResolutionError",
                [
                    "ResourceInaccessible",
                    {
                        "command": "pip",
                        "message": "403",
                        "registry_url": ["Some", 123],
                    },
                ],
            ],
        },
        {
            "code": 1,
            "level": "warn",
            "type": [
                "DependencyResolutionError",
                [
                    "ResourceInaccessible",
                    {
                        "command": "pip",
                        "message": "403",
                        "registry_url": ["Other", "https://example.com"],
                    },
                ],
            ],
        },
    ],
)
def test_invalid_cli_error_entries_fail(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad_error: Any
) -> None:
    payload = _valid_report(
        results=[{"check_id": "finding.1"}],
        errors=[bad_error],
    )
    result = _run_with_report_writer(
        tmp_path,
        monkeypatch,
        lambda p: p.write_text(json.dumps(payload), encoding="utf-8"),
    )
    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()


def test_fatal_error_level_fails_atomically(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload = _valid_report(
        results=[{"check_id": "partial.finding"}],
        errors=[
            {
                "code": 2,
                "level": "error",
                "type": "Fatal error",
                "message": "RAW_SENSITIVE_ERROR",
            }
        ],
    )
    result = _run_with_report_writer(
        tmp_path,
        monkeypatch,
        lambda p: p.write_text(json.dumps(payload), encoding="utf-8"),
    )
    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()
    assert result.error is not None
    assert "RAW_SENSITIVE_ERROR" not in result.error


def test_empty_scanned_with_nonempty_errors_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload = _valid_report(
        scanned=[],
        errors=[{"code": 0, "level": "warn", "type": "SemgrepWarning"}],
    )
    result = _run_with_report_writer(
        tmp_path,
        monkeypatch,
        lambda p: p.write_text(json.dumps(payload), encoding="utf-8"),
    )
    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()


def test_empty_scanned_with_no_errors_succeeds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload = _valid_report(scanned=[], errors=[])
    result = _run_with_report_writer(
        tmp_path,
        monkeypatch,
        lambda p: p.write_text(json.dumps(payload), encoding="utf-8"),
    )
    assert result.status is ScannerStatus.SUCCESS
    assert result.raw_findings == ()


# ---------------------------------------------------------------------------
# skip_reason & skipped_target validation tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "reason",
    [
        "always_skipped",
        "semgrepignore_patterns_match",
        "cli_include_flags_do_not_match",
        "cli_exclude_flags_match",
        "exceeded_size_limit",
        "analysis_failed_parser_or_internal_error",
        "excluded_by_config",
        "wrong_language",
        "too_big",
        "minified",
        "binary",
        "irrelevant_rule",
        "too_many_matches",
        "Gitignore_patterns_match",
        "Dotfile",
        "Nonexistent_file",
        "insufficient_permissions",
    ],
)
def test_all_accepted_skip_reasons(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reason: str
) -> None:
    payload = _valid_report(
        skipped=[
            {
                "path": "src/ignored.py",
                "reason": reason,
                "details": "detail",
                "rule_id": "rule.1",
                "extra": True,
            }
        ]
    )
    result = _run_with_report_writer(
        tmp_path,
        monkeypatch,
        lambda p: p.write_text(json.dumps(payload), encoding="utf-8"),
    )
    assert result.status is ScannerStatus.SUCCESS


@pytest.mark.parametrize(
    "bad_skipped_target",
    [
        "src/ignored.py",
        {},
        {"path": "a.py"},
        {"reason": "too_big"},
        {"path": "", "reason": "too_big"},
        {"path": "   ", "reason": "too_big"},
        {"path": 123, "reason": "too_big"},
        # Wrong casing (case-sensitive) and unknown skip reasons
        {"path": "a.py", "reason": "Always_skipped"},
        {"path": "a.py", "reason": "gitignore_patterns_match"},
        {"path": "a.py", "reason": "dotfile"},
        {"path": "a.py", "reason": "nonexistent_file"},
        {"path": "a.py", "reason": "TOO_BIG"},
        {"path": "a.py", "reason": "invented_reason"},
        {"path": "a.py", "reason": 123},
        # Malformed optional fields
        {"path": "a.py", "reason": "too_big", "details": 123},
        {"path": "a.py", "reason": "too_big", "rule_id": None},
    ],
)
def test_invalid_skipped_targets_and_reasons_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad_skipped_target: Any
) -> None:
    payload = _valid_report(skipped=[bad_skipped_target])
    result = _run_with_report_writer(
        tmp_path,
        monkeypatch,
        lambda p: p.write_text(json.dumps(payload), encoding="utf-8"),
    )
    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()


# ---------------------------------------------------------------------------
# Temporary-directory cleanup tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("succeed", [True, False])
def test_temporary_directory_cleaned_up_on_success_and_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, succeed: bool
) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    created_dirs: list[Path] = []
    real_tempdir = tempfile.TemporaryDirectory

    class TrackingTemporaryDirectory:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            self._inner = real_tempdir(*args, **kwargs)

        def __enter__(self) -> str:
            path_str = self._inner.__enter__()
            created_dirs.append(Path(path_str))
            return path_str

        def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> Any:
            return self._inner.__exit__(exc_type, exc, tb)

    monkeypatch.setattr(
        semgrep_module.tempfile,
        "TemporaryDirectory",
        TrackingTemporaryDirectory,
    )
    monkeypatch.setattr(
        semgrep_module, "is_executable_available", lambda _exe: True
    )

    def fake_run(args: Any, **kwargs: Any) -> CommandResult:
        cmd = list(args)
        if cmd[1] == "--version":
            return CommandResult(tuple(cmd), 0, stdout="1.95.0\n")
        if succeed:
            _write_json_report(cmd, _valid_report())
            return CommandResult(tuple(cmd), 0)
        return CommandResult(tuple(cmd), 2)

    monkeypatch.setattr(semgrep_module, "run_command", fake_run)

    result = SemgrepScanner().scan(_make_context(target))
    assert result.status is (
        ScannerStatus.SUCCESS if succeed else ScannerStatus.FAILED
    )
    assert len(created_dirs) == 1
    assert not created_dirs[0].exists()


def test_temporary_directory_creation_oserror_returns_failed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "repo"
    target.mkdir()

    monkeypatch.setattr(
        semgrep_module, "is_executable_available", lambda _exe: True
    )
    monkeypatch.setattr(
        semgrep_module,
        "run_command",
        lambda args, **kw: CommandResult(tuple(args), 0, stdout="1.95.0\n"),
    )

    def fail_tempdir(*args: Any, **kwargs: Any) -> Any:
        raise OSError("disk full /secret/tmp")

    monkeypatch.setattr(
        semgrep_module.tempfile, "TemporaryDirectory", fail_tempdir
    )

    result = SemgrepScanner().scan(_make_context(target))
    assert result.status is ScannerStatus.FAILED
    assert result.raw_findings == ()
    assert result.error is not None
    assert "/secret/tmp" not in result.error