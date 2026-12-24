"""Semgrep static-analysis (SAST) scanner adapter for VibeGuard.

Known limitation: Repository-controlled ignore protection inspects only the
target root's ``.semgrepignore`` entry via ``lstat()`` and does not perform
an ancestor-directory search for ``.semgrepignore`` files.
"""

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

SCANNER_NAME = "semgrep"
SEMGREP_EXECUTABLE = "semgrep"
MIN_SEMGREP_VERSION = (1, 90, 0)

SEMGREP_ENV: dict[str, str] = {
    "SEMGREP_SEND_METRICS": "off",
    "SEMGREP_ENABLE_VERSION_CHECK": "0",
}

_SEMGREP_VERSION_RE = re.compile(
    r"^(?:semgrep[ \t]+)?v?([0-9]+)\.([0-9]+)\.([0-9]+)"
    r"(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$",
    re.IGNORECASE,
)

_VALID_ERROR_LEVELS: frozenset[str] = frozenset({"error", "warn", "info"})

_VALID_ERROR_TYPE_STRINGS: frozenset[str] = frozenset(
    {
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
    }
)

_VALID_SCA_PARSER_NAMES: frozenset[str] = frozenset(
    {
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
    }
)

_VALID_SKIP_REASONS: frozenset[str] = frozenset(
    {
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
    }
)


class SemgrepScanner:
    """Scanner adapter that executes Semgrep safely via subprocess.

    Known limitation: Only the target root's ``.semgrepignore`` entry is
    inspected via ``lstat()``; ancestor directories are not searched for
    ``.semgrepignore`` files.
    """

    def __init__(
        self,
        executable: str = SEMGREP_EXECUTABLE,
        local_config: Path | None = None,
    ) -> None:
        if not isinstance(executable, str) or not executable.strip():
            raise ValueError("Semgrep executable name cannot be empty.")
        if local_config is not None and not isinstance(local_config, Path):
            raise TypeError("local_config must be a Path instance or None.")
        self._executable = executable
        self._local_config = local_config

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

        resolved_local_config: Path | None = None
        if self._local_config is not None:
            config_or_error = _validate_local_config(
                self._local_config,
                target=target,
            )
            if isinstance(config_or_error, str):
                return _failed_result(config_or_error, warnings)
            resolved_local_config = config_or_error

        if context.offline and self._local_config is None:
            warnings.append(
                "Semgrep scan skipped in offline mode because no local "
                "configuration was provided."
            )
            return ScannerRunResult(
                scanner=SCANNER_NAME,
                status=ScannerStatus.SKIPPED,
                raw_findings=(),
                error=None,
                warnings=tuple(warnings),
            )

        ignore_error = _check_repo_semgrepignore(target)
        if ignore_error is not None:
            return _failed_result(ignore_error, warnings)

        warnings.append(
            "Only the target root .semgrepignore is checked; "
            "ancestor-directory .semgrepignore files are not inspected."
        )

        if not self.is_available():
            return _failed_result(
                "Semgrep executable not found in PATH. "
                "Install Semgrep >= 1.90.0 and retry.",
                warnings,
            )

        if context.offline and resolved_local_config is not None:
            warnings.append(
                "Offline mode uses the supplied local Semgrep configuration, "
                "which may still reference remote resources; VibeGuard does "
                "not enforce OS-level network isolation."
            )

        exclude_patterns = _extract_exclude_patterns(
            context.config.exclude,
            warnings,
        )

        version_error = self._check_version(deadline, context.timeout_seconds)
        if version_error is not None:
            return _failed_result(version_error, warnings)

        try:
            with tempfile.TemporaryDirectory() as tmp_dir_str:
                report_path = Path(tmp_dir_str) / "semgrep-report.json"
                findings, scan_warnings, scan_error = self._run_semgrep_scan(
                    target=target,
                    local_config=resolved_local_config,
                    report_path=report_path,
                    max_file_size=context.config.max_file_size,
                    exclude_patterns=exclude_patterns,
                    deadline=deadline,
                    total_timeout=context.timeout_seconds,
                )
        except OSError:
            return _failed_result(
                "Failed to prepare temporary files for Semgrep execution.",
                warnings,
            )

        warnings.extend(scan_warnings)
        if scan_error is not None:
            return _failed_result(scan_error, warnings)

        return ScannerRunResult(
            scanner=SCANNER_NAME,
            status=ScannerStatus.SUCCESS,
            raw_findings=tuple(findings),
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
            return f"Semgrep scan timed out after {total_timeout}s."

        result = run_command(
            [self._executable, "--version"],
            timeout_seconds=remaining,
            env=SEMGREP_ENV,
        )
        if result.missing_executable:
            return (
                "Semgrep executable not found in PATH. "
                "Install Semgrep >= 1.90.0 and retry."
            )
        if result.timed_out:
            return f"Semgrep version check timed out after {total_timeout}s."
        if result.error is not None:
            return "Failed to execute Semgrep version check."
        if result.returncode is None:
            return "Failed to execute Semgrep version check."
        if result.returncode != 0:
            return (
                "Failed to verify Semgrep version "
                f"(exit code {result.returncode})."
            )

        return _validate_version_output(result.stdout)

    def _run_semgrep_scan(
        self,
        *,
        target: Path,
        local_config: Path | None,
        report_path: Path,
        max_file_size: int,
        exclude_patterns: list[str],
        deadline: float,
        total_timeout: int,
    ) -> tuple[list[dict[str, Any]], list[str], str | None]:
        remaining = _remaining_budget(deadline)
        if remaining is None:
            return [], [], f"Semgrep scan timed out after {total_timeout}s."

        config_value = str(local_config) if local_config is not None else "auto"
        args = [
            self._executable,
            "scan",
            "--config",
            config_value,
            "--json-output",
            str(report_path),
            "--metrics=off",
            "--disable-version-check",
            "--disable-nosem",
            "--no-git-ignore",
            "--no-suppress-errors",
            "--quiet",
            "--max-target-bytes",
            str(max_file_size),
            *(f"--exclude={pattern}" for pattern in exclude_patterns),
            str(target),
        ]

        result = run_command(
            args,
            timeout_seconds=remaining,
            env=SEMGREP_ENV,
        )
        failure = _check_semgrep_command_result(
            result=result,
            total_timeout=total_timeout,
        )
        if failure is not None:
            return [], [], failure

        return _load_and_validate_report(report_path)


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
        resolved = target_path.resolve(strict=True)
    except FileNotFoundError:
        return "Target directory does not exist."
    except PermissionError:
        return "Permission denied accessing target directory."
    except (OSError, RuntimeError):
        return "Unable to resolve target directory."

    try:
        resolved_stat = resolved.stat()
    except FileNotFoundError:
        return "Target directory does not exist."
    except PermissionError:
        return "Permission denied accessing target directory."
    except OSError:
        return "Unable to access target directory."

    if not stat.S_ISDIR(resolved_stat.st_mode):
        return "Target path must be a directory."

    return resolved


def _validate_local_config(local_config: Path, *, target: Path) -> Path | str:
    try:
        local_lstat = local_config.lstat()
    except FileNotFoundError:
        return "Local Semgrep configuration path does not exist."
    except PermissionError:
        return "Permission denied accessing local Semgrep configuration."
    except OSError:
        return "Unable to inspect local Semgrep configuration."

    if stat.S_ISLNK(local_lstat.st_mode):
        return "Local Semgrep configuration cannot be a symlink."

    try:
        resolved = local_config.resolve(strict=True)
    except FileNotFoundError:
        return "Local Semgrep configuration path does not exist."
    except PermissionError:
        return "Permission denied accessing local Semgrep configuration."
    except (OSError, RuntimeError):
        return "Unable to resolve local Semgrep configuration."

    try:
        resolved_stat = resolved.stat()
    except FileNotFoundError:
        return "Local Semgrep configuration path does not exist."
    except PermissionError:
        return "Permission denied accessing local Semgrep configuration."
    except OSError:
        return "Unable to access local Semgrep configuration."

    if not (
        stat.S_ISREG(resolved_stat.st_mode)
        or stat.S_ISDIR(resolved_stat.st_mode)
    ):
        return (
            "Local Semgrep configuration must be a regular file or directory."
        )

    if (
        resolved == target
        or resolved.is_relative_to(target)
        or target.is_relative_to(resolved)
    ):
        return (
            "Local Semgrep configuration must be strictly outside and not an "
            "ancestor of the target directory."
        )

    return resolved


def _check_repo_semgrepignore(target: Path) -> str | None:
    ignore_path = target / ".semgrepignore"
    try:
        ignore_path.lstat()
    except FileNotFoundError:
        return None
    except PermissionError:
        return "Permission denied inspecting .semgrepignore in target directory."
    except OSError:
        return "Filesystem error inspecting .semgrepignore in target directory."

    return (
        "Repository-controlled .semgrepignore files are unsupported "
        "because they can suppress findings."
    )


def _extract_exclude_patterns(
    exclude: list[str],
    warnings: list[str],
) -> list[str]:
    patterns: list[str] = []
    skipped_blank = False

    for raw_pattern in exclude:
        stripped = raw_pattern.strip()
        if not stripped:
            skipped_blank = True
            continue
        patterns.append(stripped)

    if skipped_blank:
        warnings.append("Skipped blank exclude pattern in configuration.")

    return patterns


def _validate_version_output(stdout: str) -> str | None:
    stripped = stdout.strip()
    if not stripped or "\n" in stripped or "\r" in stripped:
        return (
            "Unable to parse Semgrep version output; "
            "stable Semgrep >= 1.90.0 is required."
        )

    match = _SEMGREP_VERSION_RE.fullmatch(stripped)
    if match is None:
        return (
            "Unable to parse Semgrep version output; "
            "stable Semgrep >= 1.90.0 is required."
        )

    major = int(match.group(1))
    minor = int(match.group(2))
    patch = int(match.group(3))
    prerelease = match.group(4)

    if prerelease is not None:
        return (
            "Stable Semgrep >= 1.90.0 is required; "
            "prerelease versions are not supported."
        )

    if (major, minor, patch) < MIN_SEMGREP_VERSION:
        return (
            "Semgrep >= 1.90.0 is required; "
            f"found unsupported version {major}.{minor}.{patch}."
        )

    return None


def _check_semgrep_command_result(
    *,
    result: CommandResult,
    total_timeout: int,
) -> str | None:
    if result.missing_executable:
        return (
            "Semgrep executable not found in PATH. "
            "Install Semgrep >= 1.90.0 and retry."
        )
    if result.timed_out:
        return f"Semgrep scan timed out after {total_timeout}s."
    if result.error is not None:
        return "Failed to execute Semgrep scan."
    if result.returncode is None:
        return "Failed to execute Semgrep scan."
    if result.returncode != 0:
        return f"Semgrep scan failed (exit code {result.returncode})."
    return None


def _reject_json_constant(value: str) -> Any:
    raise ValueError(f"Unsupported JSON constant: {value}")


def _load_and_validate_report(
    report_path: Path,
) -> tuple[list[dict[str, Any]], list[str], str | None]:
    try:
        report_stat = report_path.stat()
    except FileNotFoundError:
        return [], [], "Semgrep scan did not produce a report file."
    except PermissionError:
        return [], [], "Permission denied reading Semgrep report file."
    except OSError:
        return [], [], "Unable to access Semgrep report file."

    if not stat.S_ISREG(report_stat.st_mode):
        return [], [], "Semgrep report path is not a regular file."

    try:
        raw_text = report_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return [], [], "Failed to read Semgrep report file."

    try:
        parsed: Any = json.loads(
            raw_text,
            parse_constant=_reject_json_constant,
        )
    except (json.JSONDecodeError, ValueError):
        return [], [], "Semgrep produced invalid JSON output."

    return _validate_report_payload(parsed)


def _validate_report_payload(
    parsed: Any,
) -> tuple[list[dict[str, Any]], list[str], str | None]:
    if not isinstance(parsed, dict):
        return [], [], "Semgrep report root must be a JSON object."

    if (
        "results" not in parsed
        or "errors" not in parsed
        or "paths" not in parsed
    ):
        return [], [], "Semgrep report is missing required top-level fields."

    results = parsed["results"]
    if not isinstance(results, list) or not all(
        isinstance(item, dict) for item in results
    ):
        return [], [], "Semgrep report 'results' must be a list of objects."

    paths = parsed["paths"]
    scanned_count = _validate_paths(paths)
    if scanned_count is None:
        return [], [], "Semgrep report 'paths' structure is invalid."

    errors = parsed["errors"]
    if not isinstance(errors, list):
        return [], [], "Semgrep report 'errors' must be a list."

    error_level_count = 0
    warn_level_count = 0
    info_level_count = 0

    for entry in errors:
        level = _validate_cli_error(entry)
        if level is None:
            return [], [], "Semgrep report contains a malformed error entry."
        if level == "error":
            error_level_count += 1
        elif level == "warn":
            warn_level_count += 1
        elif level == "info":
            info_level_count += 1

    if error_level_count > 0:
        return (
            [],
            [],
            f"Semgrep reported {error_level_count} fatal error(s) during scan.",
        )

    if scanned_count == 0 and len(errors) > 0:
        return (
            [],
            [],
            "Semgrep scanned zero targets and reported scan errors.",
        )

    warnings: list[str] = []
    if warn_level_count > 0:
        warnings.append(
            f"Semgrep reported {warn_level_count} non-fatal warning(s)."
        )
    if info_level_count > 0:
        warnings.append(
            f"Semgrep reported {info_level_count} informational message(s)."
        )

    return results, warnings, None


def _validate_paths(paths: Any) -> int | None:
    if not isinstance(paths, dict):
        return None
    if "scanned" not in paths:
        return None

    scanned = paths["scanned"]
    if not isinstance(scanned, list) or not all(
        isinstance(item, str) for item in scanned
    ):
        return None

    if "skipped" in paths:
        skipped = paths["skipped"]
        if not isinstance(skipped, list) or not all(
            _is_valid_skipped_target(item) for item in skipped
        ):
            return None

    return len(scanned)


def _is_valid_skipped_target(item: Any) -> bool:
    if not isinstance(item, dict):
        return False

    path = item.get("path")
    if not isinstance(path, str) or not path.strip():
        return False

    reason = item.get("reason")
    if not isinstance(reason, str) or reason not in _VALID_SKIP_REASONS:
        return False

    if "details" in item and not isinstance(item["details"], str):
        return False

    if "rule_id" in item and not isinstance(item["rule_id"], str):
        return False

    return True


def _validate_cli_error(entry: Any) -> str | None:
    if not isinstance(entry, dict):
        return None

    if "code" not in entry or not _is_strict_int(entry["code"]):
        return None

    level = entry.get("level")
    if not isinstance(level, str) or level not in _VALID_ERROR_LEVELS:
        return None

    if "type" not in entry or not _is_valid_error_type(entry["type"]):
        return None

    return level


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_valid_error_type(value: Any) -> bool:
    if isinstance(value, str):
        return value in _VALID_ERROR_TYPE_STRINGS

    if not isinstance(value, list) or len(value) != 2:
        return False

    tag, payload = value
    if not isinstance(tag, str):
        return False

    if tag == "PatternParseError":
        return isinstance(payload, list) and all(
            isinstance(item, str) for item in payload
        )

    if tag == "PartialParsing":
        return isinstance(payload, list) and all(
            _is_valid_location(item) for item in payload
        )

    if tag == "IncompatibleRule":
        return _is_valid_incompatible_rule(payload)

    if tag == "DependencyResolutionError":
        return _is_valid_resolution_error_kind(payload)

    return False


def _is_valid_location(value: Any) -> bool:
    if not isinstance(value, dict):
        return False

    path = value.get("path")
    if not isinstance(path, str) or not path.strip():
        return False

    if "start" not in value or not _is_valid_position(value["start"]):
        return False

    if "end" not in value or not _is_valid_position(value["end"]):
        return False

    return True


def _is_valid_position(value: Any) -> bool:
    if not isinstance(value, dict):
        return False

    if "line" not in value or not _is_strict_int(value["line"]):
        return False

    if "col" not in value or not _is_strict_int(value["col"]):
        return False

    if "offset" in value and not _is_strict_int(value["offset"]):
        return False

    return True


def _is_valid_incompatible_rule(value: Any) -> bool:
    if not isinstance(value, dict):
        return False

    if "rule_id" not in value or not isinstance(value["rule_id"], str):
        return False

    if "this_version" not in value or not isinstance(
        value["this_version"], str
    ):
        return False

    if "min_version" in value and not isinstance(value["min_version"], str):
        return False

    if "max_version" in value and not isinstance(value["max_version"], str):
        return False

    return True


def _is_valid_command_message_obj(value: Any) -> bool:
    if not isinstance(value, dict):
        return False

    if "command" not in value or not isinstance(value["command"], str):
        return False

    if "message" not in value or not isinstance(value["message"], str):
        return False

    return True


def _is_valid_resource_inaccessible(value: Any) -> bool:
    if not _is_valid_command_message_obj(value):
        return False

    if "registry_url" not in value:
        return False

    registry_url = value["registry_url"]
    if isinstance(registry_url, str):
        return registry_url == "None"

    if isinstance(registry_url, list) and len(registry_url) == 2:
        return registry_url[0] == "Some" and isinstance(registry_url[1], str)

    return False


def _is_valid_resolution_error_kind(value: Any) -> bool:
    if isinstance(value, str):
        return value == "UnsupportedManifest"

    if not isinstance(value, list) or len(value) != 2:
        return False

    tag, payload = value
    if not isinstance(tag, str):
        return False

    if tag in {"MissingRequirement", "ParseDependenciesFailed"}:
        return isinstance(payload, str)

    if tag in {"ResolutionCmdFailed", "IncompleteDependencyResolution"}:
        return _is_valid_command_message_obj(payload)

    if tag == "ScaParseError":
        return (
            isinstance(payload, str) and payload in _VALID_SCA_PARSER_NAMES
        )

    if tag == "ResourceInaccessible":
        return _is_valid_resource_inaccessible(payload)

    return False