"""Internal helper for safe cross-platform CLI subprocess execution."""

import math
import os
import shutil
import subprocess
import threading
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True, slots=True)
class CommandResult:
    """Normalized outcome of an external CLI command execution."""

    command: tuple[str, ...]
    returncode: int | None
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False
    missing_executable: bool = False
    error: str | None = None


def is_executable_available(executable: str) -> bool:
    """Return True if the given executable can be resolved in PATH."""
    if not isinstance(executable, str) or not executable.strip():
        raise ValueError("Executable name cannot be empty.")
    return shutil.which(executable) is not None


def run_command(
    args: Sequence[str],
    *,
    cwd: Path | None = None,
    timeout_seconds: int | float = 120,
    env: Mapping[str, str] | None = None,
) -> CommandResult:
    """Execute an external command safely without a shell."""
    if isinstance(args, (str, bytes)) or not isinstance(args, Sequence):
        raise TypeError("args must be a sequence of strings.")
    if not args:
        raise ValueError("Command arguments cannot be empty.")

    command = tuple(args)
    if not all(isinstance(arg, str) for arg in command):
        raise TypeError("All command arguments must be strings.")

    executable = command[0]
    if not executable.strip():
        raise ValueError("Executable name cannot be empty.")

    if (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, (int, float))
    ):
        raise TypeError("timeout_seconds must be a number.")
    if isinstance(timeout_seconds, float) and not math.isfinite(timeout_seconds):
        raise ValueError("timeout_seconds must be a finite number.")
    if timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be greater than zero.")
    if timeout_seconds > threading.TIMEOUT_MAX:
        raise ValueError(
            f"timeout_seconds must not exceed {threading.TIMEOUT_MAX}."
        )

    if cwd is not None and not isinstance(cwd, Path):
        raise TypeError("cwd must be a Path instance or None.")

    merged_env: dict[str, str] | None = None
    if env is not None:
        if not isinstance(env, Mapping):
            raise TypeError("env must be a mapping or None.")
        if not all(
            isinstance(key, str) and isinstance(value, str)
            for key, value in env.items()
        ):
            raise TypeError("env keys and values must be strings.")
        merged_env = os.environ.copy()
        merged_env.update(env)

    search_path = merged_env.get("PATH") if merged_env is not None else None
    resolved_executable = shutil.which(executable, path=search_path)
    if resolved_executable is None:
        return CommandResult(
            command=command,
            returncode=None,
            missing_executable=True,
            error=f"Executable not found: {executable}",
        )

    if cwd is not None:
        if not cwd.exists():
            return CommandResult(
                command=command,
                returncode=None,
                missing_executable=False,
                error=f"Working directory does not exist: {cwd}",
            )
        if not cwd.is_dir():
            return CommandResult(
                command=command,
                returncode=None,
                missing_executable=False,
                error=f"Working directory is not a directory: {cwd}",
            )

    try:
        completed = subprocess.run(
            [resolved_executable, *command[1:]],
            cwd=str(cwd) if cwd is not None else None,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_seconds,
            env=merged_env,
            shell=False,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return CommandResult(
            command=command,
            returncode=None,
            stdout="",
            stderr="",
            timed_out=True,
            missing_executable=False,
            error=f"Command '{executable}' timed out after {timeout_seconds}s.",
        )
    except PermissionError as exc:
        return CommandResult(
            command=command,
            returncode=None,
            missing_executable=False,
            error=f"Permission denied executing '{executable}': {exc}",
        )
    except FileNotFoundError as exc:
        if cwd is not None and (
            not cwd.is_dir() or exc.filename == str(cwd)
        ):
            return CommandResult(
                command=command,
                returncode=None,
                missing_executable=False,
                error=f"Working directory error ({cwd}): {exc}",
            )
        if (
            exc.filename in {executable, resolved_executable}
            or shutil.which(executable, path=search_path) is None
        ):
            return CommandResult(
                command=command,
                returncode=None,
                missing_executable=True,
                error=f"Executable not found: {executable}",
            )
        return CommandResult(
            command=command,
            returncode=None,
            missing_executable=False,
            error=f"Failed to execute '{executable}': {exc}",
        )
    except OSError as exc:
        return CommandResult(
            command=command,
            returncode=None,
            missing_executable=False,
            error=f"Failed to execute '{executable}': {exc}",
        )

    return CommandResult(
        command=command,
        returncode=completed.returncode,
        stdout=completed.stdout or "",
        stderr=completed.stderr or "",
    )