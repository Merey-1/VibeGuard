
"""Command-line interface for VibeGuard."""

from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.markup import escape

from vibeguard import __version__
from vibeguard.config import (
    load_config,
    normalize_fail_on,
    normalize_scanners,
)

app = typer.Typer(
    name="vibeguard",
    help="Local repository security auditor.",
    no_args_is_help=True,
)

console = Console()


def version_callback(value: bool) -> None:
    if value:
        console.print(f"VibeGuard version {escape(__version__)}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            callback=version_callback,
            is_eager=True,
            help="Show the application version.",
        ),
    ] = False,
) -> None:
    """VibeGuard: local repository security auditor."""


@app.command()
def scan(
    path: Annotated[
        Path,
        typer.Argument(help="Path to the repository to scan."),
    ],
    format: Annotated[
        str,
        typer.Option("--format", help="Report format: json or html."),
    ] = "json",
    output: Annotated[
        Path | None,
        typer.Option("--output", help="Output report path."),
    ] = None,
    fail_on: Annotated[
        str | None,
        typer.Option(
            "--fail-on",
            help="Minimum severity for a failing scan (default: high).",
        ),
    ] = None,
    offline: Annotated[
        bool,
        typer.Option("--offline", help="Disable network-dependent scanning."),
    ] = False,
    scanners: Annotated[
        str | None,
        typer.Option("--scanners", help="Comma-separated scanner names."),
    ] = None,
    config: Annotated[
        Path | None,
        typer.Option("--config", help="Path to a YAML configuration file."),
    ] = None,
) -> None:
    """Validate the target and display Phase 1 status."""

    if not path.exists():
        console.print(
            f"[red]Error:[/red] Target path does not exist: {escape(str(path))}"
        )
        raise typer.Exit(code=1)

    if not path.is_dir():
        console.print(
            f"[red]Error:[/red] Target must be a directory: {escape(str(path))}"
        )
        raise typer.Exit(code=1)

    if format.lower() not in {"json", "html"}:
        console.print("[red]Error:[/red] Format must be json or html.")
        raise typer.Exit(code=1)

    validated_fail_on: str | None = None
    if fail_on is not None:
        try:
            validated_fail_on = normalize_fail_on(fail_on)
        except ValueError as exc:
            console.print(f"[red]Error:[/red] {escape(str(exc))}")
            raise typer.Exit(code=1) from exc

    try:
        scan_config = load_config(config)
    except (FileNotFoundError, ValueError) as exc:
        console.print(f"[red]Configuration error:[/red] {escape(str(exc))}")
        raise typer.Exit(code=1) from exc

    effective_fail_on = (
        validated_fail_on
        if validated_fail_on is not None
        else scan_config.fail_on
    )

    if scanners is not None:
        try:
            selected_scanners = normalize_scanners(scanners.split(","))
        except ValueError as exc:
            console.print(f"[red]Error:[/red] {escape(str(exc))}")
            raise typer.Exit(code=1) from exc
    else:
        selected_scanners = scan_config.scanners

    console.print("[bold blue]VibeGuard[/bold blue] — Phase 1")
    console.print(f"Target: {escape(str(path.resolve()))}")
    console.print(f"Format: {escape(format.lower())}")
    console.print(f"Fail threshold: {escape(effective_fail_on)}")
    console.print(f"Offline mode: {offline or scan_config.offline}")
    console.print(f"Scanners: {escape(', '.join(selected_scanners))}")

    if output is not None:
        console.print(f"Output: {escape(str(output))}", soft_wrap=True)

    console.print(
        "\n[yellow]Scanning is not implemented yet. "
        "This is the Phase 1 foundation and CLI validation only.[/yellow]"
    )
