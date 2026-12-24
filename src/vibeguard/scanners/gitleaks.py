"""Gitleaks secret-detection scanner adapter for VibeGuard."""

import json
import re
import stat
import tempfile
import time
from pathlib import Path
from typing import Any

from vibeguard.models import ScannerStatus
from vibeguard.scanners._subprocess import (
    CommandResult,
    is_executable_available,
    run_command,
)
from vibeguard.scanners.base import ScanContext, ScannerRunResult

SCANNER_NAME = "gitleaks"
GITLEAKS_EXECUTABLE = "gitleaks"
GIT_EXECUTABLE = "git"
MIN_GITLEAKS_VERSION = (8, 19, 0)
BYTES_PER_MEGABYTE = 1_000_000
LEAKS_FOUND_EXIT_CODE = 2
MAX_GIT_POINTER_BYTES = 4096

TRUSTED_GITLEAKS_CONFIG_TOML = "[extend]\nuseDefault = true\n"

_GITLEAKS_VERSION_RE = re.compile(
    r"^(?:gitleaks(?:\s+version)?\s+)?v?(\d+)\.(\d+)\.(\d+)"
    r"(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$",
    re.IGNORECASE,
)


class GitleaksScanner:
    """Scanner adapter that executes Gitleaks safely via subprocess."""

    def __init__(self, executable: str = GITLEAKS_EXECUTABLE) -> None:
        if not isinstance(executable, str) or not executable.strip():
            raise ValueError("Gitleaks executable name cannot be empty.")
        self._executable = executable

    @property
    def name(self) -> str:
        return SCANNER_NAME

    def is_available(self) -> bool:
        return is_executable_available(self._executable)

    def scan(self, context: ScanContext) -> ScannerRunResult:
        deadline = time.monotonic() + context.timeout_seconds
        warnings: list[str] = []

        target_or_error = _validate_target_directory(context.target_path)
        if isinstance(target_or_error, str):
            return _failed_result(target_or_error, warnings)
        target = target_or_error

        if not self.is_available():
            return _failed_result(
                "Gitleaks executable not found in PATH. "
                "Install Gitleaks >= 8.19.0 and retry.",
                warnings,
            )

        effective_mb = _collect_config_warnings(context, warnings)

        ignore_error = _check_repo_gitleaksignore(target)
        if ignore_error is not None:
            return _failed_result(ignore_error, warnings)

        version_error = self._check_version(deadline, context.timeout_seconds)
        if version_error is not None:
            return _failed_result(version_error, warnings)

        run_git, git_error = _inspect_git_repository(
            target,
            deadline,
            context.timeout_seconds,
            warnings,
        )
        if git_error is not None:
            return _failed_result(git_error, warnings)

        try:
            with tempfile.TemporaryDirectory() as tmp_dir_str:
                tmp_dir = Path(tmp_dir_str)
                trusted_config_path = tmp_dir / "gitleaks-trusted.toml"
                trusted_config_path.write_text(
                    TRUSTED_GITLEAKS_CONFIG_TOML,
                    encoding="utf-8",
                )
                empty_ignore_path = tmp_dir / ".gitleaksignore"
                empty_ignore_path.write_text("", encoding="utf-8")

                combined_findings: list[dict[str, Any]] = []

                if run_git:
                    git_report_path = tmp_dir / "git-report.json"
                    git_findings, mode_error = self._run_gitleaks_mode(
                        mode="git",
                        target=target,
                        trusted_config_path=trusted_config_path,
                        empty_ignore_path=empty_ignore_path,
                        report_path=git_report_path,
                        effective_mb=effective_mb,
                        deadline=deadline,
                        total_timeout=context.timeout_seconds,
                    )
                    if mode_error is not None:
                        return _failed_result(mode_error, warnings)
                    combined_findings.extend(git_findings)

                dir_report_path = tmp_dir / "dir-report.json"
                dir_findings, mode_error = self._run_gitleaks_mode(
                    mode="dir",
                    target=target,
                    trusted_config_path=trusted_config_path,
                    empty_ignore_path=empty_ignore_path,
                    report_path=dir_report_path,
                    effective_mb=effective_mb,
                    deadline=deadline,
                    total_timeout=context.timeout_seconds,
                )
                if mode_error is not None:
                    return _failed_result(mode_error, warnings)
                combined_findings.extend(dir_findings)
        except OSError:
            return _failed_result(
                "Failed to prepare temporary files for Gitleaks execution.",
                warnings,
            )

        return ScannerRunResult(
            scanner=SCANNER_NAME,
            status=ScannerStatus.SUCCESS,
            raw_findings=tuple(combined_findings),
            error=None,
            warnings=tuple(warnings),
        )

    def _check_version(
        self,
        deadline: float,
        total_timeout: int,
    ) -> str | None:
        remaining = _remaining_budget(deadline)
        if remaining is None:
            return f"Gitleaks scan timed out after {total_timeout}s."

        result = run_command(
            [self._executable, "version"],
            timeout_seconds=remaining,
        )
        if result.missing_executable:
            return (
                "Gitleaks executable not found in PATH. "
                "Install Gitleaks >= 8.19.0 and retry."
            )
        if result.timed_out:
            return f"Gitleaks version check timed out after {total_timeout}s."
        if result.returncode is None:
            return "Failed to execute Gitleaks version check."
        if result.returncode != 0:
            return (
                "Failed to verify Gitleaks version "
                f"(exit code {result.returncode})."
            )

        return _validate_version_output(result.stdout)

    def _run_gitleaks_mode(
        self,
        *,
        mode: str,
        target: Path,
        trusted_config_path: Path,
        empty_ignore_path: Path,
        report_path: Path,
        effective_mb: int,
        deadline: float,
        total_timeout: int,
    ) -> tuple[list[dict[str, Any]], str | None]:
        remaining = _remaining_budget(deadline)
        if remaining is None:
            return [], f"Gitleaks scan timed out after {total_timeout}s."

        args = [
            self._executable,
            mode,
            "--config",
            str(trusted_config_path),
            "--gitleaks-ignore-path",
            str(empty_ignore_path),
            "--ignore-gitleaks-allow",
            "--report-format",
            "json",
            "--report-path",
            str(report_path),
            "--redact=100",
            "--exit-code",
            str(LEAKS_FOUND_EXIT_CODE),
            "--no-banner",
            "--no-color",
            "--max-target-megabytes",
            str(effective_mb),
            str(target),
        ]

        result = run_command(args, timeout_seconds=remaining)
        failure = _check_gitleaks_command_result(
            result=result,
            mode=mode,
            total_timeout=total_timeout,
        )
        if failure is not None:
            return [], failure

        return _load_and_validate_report(
            report_path=report_path,
            mode=mode,
            returncode=result.returncode,
        )


def _failed_result(error: str, warnings: list[str]) -> ScannerRunResult:
    return ScannerRunResult(
        scanner=SCANNER_NAME,
        status=ScannerStatus.FAILED,
        raw_findings=(),
        error=error,
        warnings=tuple(warnings),
    )


def _remaining_budget(deadline: float) -> float | None:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return None
    return remaining


def _validate_target_directory(target_path: Path) -> Path | str:
    try:
        target_stat = target_path.stat()
    except FileNotFoundError:
        return "Target directory does not exist."
    except PermissionError:
        return "Permission denied accessing target directory."
    except OSError:
        return "Unable to access target directory."

    if not stat.S_ISDIR(target_stat.st_mode):
        return "Target path must be a directory."

    try:
        return target_path.resolve()
    except (OSError, RuntimeError):
        return "Unable to resolve target directory."


def _check_repo_gitleaksignore(target: Path) -> str | None:
    ignore_path = target / ".gitleaksignore"
    try:
        ignore_path.lstat()
    except FileNotFoundError:
        return None
    except PermissionError:
        return "Permission denied inspecting .gitleaksignore in target directory."
    except OSError:
        return "Filesystem error inspecting .gitleaksignore in target directory."

    return (
        "Repository-controlled .gitleaksignore files are unsupported "
        "because they can suppress findings."
    )


def _collect_config_warnings(context: ScanContext, warnings: list[str]) -> int:
    if context.config.exclude:
        warnings.append(
            "Configured exclude patterns are not applied by the Gitleaks "
            "scanner; excluded paths may still be scanned."
        )

    configured_bytes = context.config.max_file_size
    effective_mb = max(1, configured_bytes // BYTES_PER_MEGABYTE)
    effective_bytes = effective_mb * BYTES_PER_MEGABYTE

    if configured_bytes < BYTES_PER_MEGABYTE:
        warnings.append(
            f"Configured max_file_size ({configured_bytes} bytes) is below "
            "Gitleaks' 1 MB minimum; passing --max-target-megabytes 1. This "
            "is a coarse upstream limit and not exact byte-level "
            "enforcement, so larger files may still be scanned."
        )
    elif effective_bytes != configured_bytes:
        warnings.append(
            f"Configured max_file_size ({configured_bytes} bytes) was "
            f"conservatively rounded down to --max-target-megabytes "
            f"{effective_mb}. This is a coarse upstream limit and not "
            "exact byte-level enforcement."
        )

    return effective_mb


def _validate_version_output(stdout: str) -> str | None:
    stripped = stdout.strip()
    match = _GITLEAKS_VERSION_RE.fullmatch(stripped)
    if match is None:
        return (
            "Unable to parse Gitleaks version output; "
            "stable Gitleaks >= 8.19.0 is required."
        )

    major = int(match.group(1))
    minor = int(match.group(2))
    patch = int(match.group(3))
    prerelease = match.group(4)

    if prerelease is not None:
        return (
            "Stable Gitleaks >= 8.19.0 is required; "
            "prerelease versions are not supported."
        )

    if (major, minor, patch) < MIN_GITLEAKS_VERSION:
        return (
            "Gitleaks >= 8.19.0 is required; "
            f"found unsupported version {major}.{minor}.{patch}."
        )

    return None


def _inspect_git_repository(
    target: Path,
    deadline: float,
    total_timeout: int,
    warnings: list[str],
) -> tuple[bool, str | None]:
    git_marker = target / ".git"
    try:
        marker_lstat = git_marker.lstat()
    except FileNotFoundError:
        return False, None
    except PermissionError:
        return False, "Permission denied inspecting .git entry in target directory."
    except OSError:
        return False, "Filesystem error inspecting .git entry in target directory."

    if stat.S_ISLNK(marker_lstat.st_mode):
        warnings.append(
            "Git history skipped: symlinked .git entries are not supported."
        )
        return False, None

    if stat.S_ISDIR(marker_lstat.st_mode):
        return _check_git_head(target, deadline, total_timeout, warnings)

    if stat.S_ISREG(marker_lstat.st_mode):
        has_valid_pointer, pointer_error = _validate_git_pointer_file(
            target=target,
            git_file=git_marker,
            warnings=warnings,
        )
        if pointer_error is not None:
            return False, pointer_error
        if not has_valid_pointer:
            return False, None
        return _check_git_head(target, deadline, total_timeout, warnings)

    warnings.append(
        "Git history skipped: .git is neither a directory nor a regular file."
    )
    return False, None


def _validate_git_pointer_file(
    *,
    target: Path,
    git_file: Path,
    warnings: list[str],
) -> tuple[bool, str | None]:
    try:
        with git_file.open("rb") as handle:
            raw_bytes = handle.read(MAX_GIT_POINTER_BYTES)
    except PermissionError:
        return False, "Permission denied reading .git pointer file."
    except OSError:
        return False, "Filesystem error reading .git pointer file."

    text = raw_bytes.decode("utf-8", errors="replace").lstrip("\ufeff")
    non_empty_lines = [line.strip() for line in text.splitlines() if line.strip()]
    if len(non_empty_lines) != 1 or not non_empty_lines[0].lower().startswith("gitdir:"):
        warnings.append(
            "Git history skipped: .git file is not a valid gitdir pointer."
        )
        return False, None

    raw_pointer = non_empty_lines[0][len("gitdir:") :].strip()
    if not raw_pointer:
        warnings.append(
            "Git history skipped: .git pointer file specifies an empty gitdir path."
        )
        return False, None

    try:
        candidate = Path(raw_pointer)
        gitdir_path = candidate if candidate.is_absolute() else (target / candidate)
        pointer_stat = gitdir_path.stat()
    except FileNotFoundError:
        warnings.append(
            "Git history skipped: .git pointer target does not exist."
        )
        return False, None
    except NotADirectoryError:
        warnings.append(
            "Git history skipped: .git pointer target path is invalid."
        )
        return False, None
    except PermissionError:
        return False, "Permission denied accessing .git pointer target."
    except ValueError:
        return False, "Malformed .git pointer target path."
    except OSError:
        return False, "Filesystem error accessing .git pointer target."

    if not stat.S_ISDIR(pointer_stat.st_mode):
        warnings.append(
            "Git history skipped: .git pointer target is not a directory."
        )
        return False, None

    return True, None


def _check_git_head(
    target: Path,
    deadline: float,
    total_timeout: int,
    warnings: list[str],
) -> tuple[bool, str | None]:
    remaining = _remaining_budget(deadline)
    if remaining is None:
        return False, f"Gitleaks scan timed out after {total_timeout}s."

    result = run_command(
        [
            GIT_EXECUTABLE,
            "-C",
            str(target),
            "rev-parse",
            "--verify",
            "--quiet",
            "HEAD",
        ],
        timeout_seconds=remaining,
    )
    if result.missing_executable:
        return (
            False,
            "Git executable not found in PATH; required to scan Git repository history.",
        )
    if result.timed_out:
        return False, f"Git repository check timed out after {total_timeout}s."
    if result.returncode is None:
        return False, "Failed to execute Git repository check."
    if result.returncode == 0:
        return True, None
    if result.returncode == 1:
        warnings.append(
            "Git history scan skipped: repository has no commits yet."
        )
        return False, None

    return False, f"Git repository check failed (exit code {result.returncode})."


def _check_gitleaks_command_result(
    *,
    result: CommandResult,
    mode: str,
    total_timeout: int,
) -> str | None:
    if result.missing_executable:
        return (
            "Gitleaks executable not found in PATH. "
            "Install Gitleaks >= 8.19.0 and retry."
        )
    if result.timed_out:
        return f"Gitleaks {mode} scan timed out after {total_timeout}s."
    if result.returncode is None:
        return f"Failed to execute Gitleaks {mode} scan."
    if result.returncode not in (0, LEAKS_FOUND_EXIT_CODE):
        return f"Gitleaks {mode} scan failed (exit code {result.returncode})."
    return None


def _load_and_validate_report(
    *,
    report_path: Path,
    mode: str,
    returncode: int | None,
) -> tuple[list[dict[str, Any]], str | None]:
    try:
        report_stat = report_path.stat()
    except FileNotFoundError:
        return [], f"Gitleaks {mode} scan did not produce a report file."
    except PermissionError:
        return [], f"Permission denied reading Gitleaks {mode} report file."
    except OSError:
        return [], f"Unable to access Gitleaks {mode} report file."

    if not stat.S_ISREG(report_stat.st_mode):
        return [], f"Gitleaks {mode} report path is not a regular file."

    try:
        raw_text = report_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return [], f"Failed to read Gitleaks {mode} report file."

    try:
        parsed: Any = json.loads(raw_text)
    except json.JSONDecodeError:
        return [], f"Gitleaks {mode} produced invalid JSON output."

    if returncode == 0:
        if parsed is None:
            return [], None
        if not isinstance(parsed, list) or len(parsed) != 0:
            return (
                [],
                f"Gitleaks {mode} report contents are inconsistent with exit code 0.",
            )
        return [], None

    if not isinstance(parsed, list) or len(parsed) == 0:
        return (
            [],
            f"Gitleaks {mode} exited with code {LEAKS_FOUND_EXIT_CODE} "
            "without valid findings.",
        )

    if not all(isinstance(item, dict) for item in parsed):
        return [], f"Gitleaks {mode} report contains invalid finding entries."

    return parsed, None