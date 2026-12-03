"""
asur.cli
Entry point: `asur <command> [options]`

Commands
--------
  enum   – Run subdomain + directory enumeration against a target.
  scan   – (future) Full DAST scan pipeline.
  report – (future) Generate report from existing project data.
"""
from __future__ import annotations

from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from asur.core import logger as log
from asur.core.config import init_project
from asur.core.target import Target
from asur.modules.enumeration import enumerate_directories, enumerate_subdomains

app = typer.Typer(
    name="asur",
    help="Asur — autonomous red-team security agent.",
    add_completion=False,
    rich_markup_mode="rich",
)
console = Console()

BANNER = """
[bold red]
  ___    ___    _   _   ____  
 / _ \\  / __|  | | | | |  _ \\ 
| (_) | \\__ \\  | |_| | | |_) |
 \\__,_| |___/   \\___/  |_|__/ 
[/bold red]
[dim]Autonomous Security Research Agent[/dim]
"""


def _print_banner() -> None:
    console.print(BANNER)


# ---------------------------------------------------------------------------
# enum command
# ---------------------------------------------------------------------------

@app.command()
def enum(
    target: str = typer.Argument(..., help="Target domain or URL (e.g. example.com)"),
    project: str = typer.Option(
        "", "--project", "-p",
        help="Project folder name. Defaults to sanitised domain name.",
    ),
    subdomains: bool = typer.Option(True, "--subdomains/--no-subdomains", help="Run subdomain enumeration."),
    dirs: bool = typer.Option(True, "--dirs/--no-dirs", help="Run directory enumeration."),
    wordlist_subs: Optional[Path] = typer.Option(None, "--wl-subs", help="Custom subdomain wordlist."),
    wordlist_dirs: Optional[Path] = typer.Option(None, "--wl-dirs", help="Custom directory wordlist."),
    threads: int = typer.Option(50, "--threads", "-t", help="Gobuster thread count."),
    timeout: int = typer.Option(10, "--timeout", help="Per-request timeout (seconds)."),
    extensions: str = typer.Option(
        "php,html,js,json,txt,bak,zip,xml,env",
        "--ext", help="File extensions to probe (comma-separated).",
    ),
    authorized: bool = typer.Option(
        False, "--authorized", "-y",
        help="Confirm you are authorised to test this target.",
    ),
) -> None:
    """
    Enumerate subdomains and directories for a target domain.

    You MUST pass [bold]--authorized[/bold] / [bold]-y[/bold] to confirm you have
    permission to test the target. Asur will refuse to run active scans otherwise.

    Example:
      asur enum example.com --authorized -p my_project
    """
    _print_banner()

    # --- authorization gate ---
    if not authorized:
        console.print(
            Panel(
                Text(
                    "⛔  Active scanning requires explicit authorization.\n\n"
                    "    Re-run with --authorized / -y to confirm you own or have\n"
                    "    written permission to test this target.",
                    justify="center",
                ),
                border_style="bold red",
                title="Authorization Required",
            )
        )
        raise typer.Exit(1)

    # --- build target ---
    t = Target(raw=target, authorized=True)
    if project:
        t.project = project

    console.print(Panel(
        f"[cyan]Target:[/cyan]  {t.base_url}\n"
        f"[cyan]Project:[/cyan] {t.project}\n"
        f"[cyan]Domain:[/cyan]  {t.domain}",
        title="[bold green]Asur :: Enumeration[/bold green]",
        border_style="green",
    ))

    # --- init project folders ---
    paths = init_project(t.project)
    log.info(f"Project folder: {paths['root']}")

    # --- save initial target state ---
    t.save(t.state_path(paths["root"]))

    # --- subdomain enum ---
    if subdomains:
        enumerate_subdomains(
            target=t,
            paths=paths,
            wordlist=wordlist_subs,
            threads=threads,
            timeout=timeout,
        )

    # --- directory enum ---
    if dirs:
        enumerate_directories(
            target=t,
            paths=paths,
            wordlist=wordlist_dirs,
            threads=threads,
            timeout=timeout,
            extensions=extensions,
        )

    # --- persist final state ---
    t.save(t.state_path(paths["root"]))

    # --- summary ---
    console.print(Panel(
        f"[green]Subdomains found:[/green]  {len(t.subdomains)}\n"
        f"[green]Paths found:[/green]      {len(t.directories)}\n\n"
        f"[dim]Results in:[/dim]  {paths['root']}",
        title="[bold green]Done[/bold green]",
        border_style="green",
    ))


# ---------------------------------------------------------------------------
# Placeholder commands (future phases)
# ---------------------------------------------------------------------------

@app.command()
def scan(
    target: str = typer.Argument(..., help="Target domain or URL."),
    project: str = typer.Option("", "--project", "-p"),
    authorized: bool = typer.Option(False, "--authorized", "-y"),
) -> None:
    """(Coming soon) Full DAST scan: enum + vulnerability probes + report."""
    console.print("[yellow]Full scan pipeline is not yet implemented. Use `asur enum` for now.[/yellow]")


@app.command()
def report(
    project: str = typer.Argument(..., help="Project folder name."),
    fmt: str = typer.Option("html", "--format", "-f", help="Output format: html | json | md"),
) -> None:
    """(Coming soon) Generate a formatted report from an existing project."""
    console.print("[yellow]Report generation is not yet implemented.[/yellow]")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    app()


if __name__ == "__main__":
    main()
