
"""Command-line interface for VibeGuard."""

from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from vibeguard import __version__
from vibeguard.config import load_config

app = typer.Typer(
    name="vibeguard",
    help="Local repository security auditor.",
    no_args_is_help=True,
)

console = Console()


def version_callback(value: bool) -> None:
    if value:
        console.print(f"VibeGuard version {__version__}")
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
        str,
        typer.Option("--fail-on", help="Minimum severity for a failing scan."),
    ] = "high",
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
        console.print(f"[red]Error:[/red] Target path does not exist: {path}")
        raise typer.Exit(code=1)

    if not path.is_dir():
        console.print(f"[red]Error:[/red] Target must be a directory: {path}")
        raise typer.Exit(code=1)

    if format.lower() not in {"json", "html"}:
        console.print("[red]Error:[/red] Format must be json or html.")
        raise typer.Exit(code=1)

    if fail_on.lower() not in {"critical", "high", "medium", "low"}:
        console.print(
            "[red]Error:[/red] fail-on must be critical, high, medium, or low."
        )
        raise typer.Exit(code=1)

    try:
        scan_config = load_config(config)
    except (FileNotFoundError, ValueError) as exc:
        console.print(f"[red]Configuration error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    selected_scanners = (
        [item.strip() for item in scanners.split(",") if item.strip()]
        if scanners
        else scan_config.scanners
    )

    if not selected_scanners:
        console.print("[red]Error:[/red] At least one scanner must be selected.")
        raise typer.Exit(code=1)

    console.print("[bold blue]VibeGuard[/bold blue] — Phase 1")
    console.print(f"Target: {path.resolve()}")
    console.print(f"Format: {format.lower()}")
    console.print(f"Fail threshold: {fail_on.lower()}")
    console.print(f"Offline mode: {offline or scan_config.offline}")
    console.print(f"Scanners: {', '.join(selected_scanners)}")

    if output:
        console.print(f"Output: {output}", soft_wrap=True)

    console.print(
        "\n[yellow]Scanning is not implemented yet. "
        "This is the Phase 1 foundation and CLI validation only.[/yellow]"
    )
