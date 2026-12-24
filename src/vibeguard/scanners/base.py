"""Base scanner contract and execution data structures for VibeGuard."""

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from vibeguard.config import ScanConfig
from vibeguard.models import ScannerStatus


@dataclass(frozen=True, slots=True)
class ScanContext:
    """Immutable runtime context passed to each scanner."""

    target_path: Path
    config: ScanConfig
    offline: bool
    timeout_seconds: int = 120

    def __post_init__(self) -> None:
        if not isinstance(self.target_path, Path):
            raise TypeError("target_path must be a Path instance.")
        if not isinstance(self.config, ScanConfig):
            raise TypeError("config must be a ScanConfig instance.")
        if not isinstance(self.offline, bool):
            raise TypeError("offline must be a bool.")
        if (
            isinstance(self.timeout_seconds, bool)
            or not isinstance(self.timeout_seconds, int)
        ):
            raise TypeError("timeout_seconds must be an int.")
        if self.timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be greater than zero.")
        if self.config.offline and not self.offline:
            raise ValueError(
                "ScanContext.offline cannot be False when config.offline is True."
            )


@dataclass(frozen=True, slots=True)
class ScannerRunResult:
    """Result returned by an individual scanner execution."""

    scanner: str
    status: ScannerStatus
    raw_findings: tuple[dict[str, Any], ...] = ()
    error: str | None = None
    warnings: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.scanner, str) or not self.scanner.strip():
            raise ValueError("scanner must be a non-empty string.")
        if not isinstance(self.status, ScannerStatus):
            raise TypeError("status must be a ScannerStatus value.")
        if not isinstance(self.raw_findings, tuple):
            raise TypeError("raw_findings must be a tuple.")
        if not all(isinstance(item, dict) for item in self.raw_findings):
            raise TypeError("All items in raw_findings must be dicts.")
        if not isinstance(self.warnings, tuple):
            raise TypeError("warnings must be a tuple.")
        if not all(isinstance(item, str) for item in self.warnings):
            raise TypeError("All items in warnings must be strings.")
        if self.error is not None and not isinstance(self.error, str):
            raise TypeError("error must be a string or None.")

        if self.status is ScannerStatus.FAILED:
            if self.error is None or not self.error.strip():
                raise ValueError(
                    "error must be a non-empty description when status is FAILED."
                )
        elif self.error is not None:
            raise ValueError("error must be None unless status is FAILED.")


class Scanner(Protocol):
    """Structural interface implemented by all VibeGuard scanners."""

    @property
    def name(self) -> str:
        """Canonical scanner identifier."""
        ...

    def is_available(self) -> bool:
        """Check local scanner readiness without network calls."""
        ...

    def scan(self, context: ScanContext) -> ScannerRunResult:
        """Run the scan and return a structured result without raising expected failures."""
        ...