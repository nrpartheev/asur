"""
asur.cli
Entry point: `asur <command> [options]`

Commands
--------
  enum    – Full enumeration pipeline: passive → brute → liveness → dirs
  checks  – Run YAML-based vuln checks against a live target URL
  show    – Pretty-print results from an existing project's database
  scan    – (future) Combined enum + checks + report
  report  – (future) Generate formatted report from project data
"""
from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from asur.core import logger as log
from asur.core.config import ASUR_ROOT, init_project
from asur.core.target import Target

app = typer.Typer(
    name="asur",
    help="Asur — autonomous red-team security agent.",
    add_completion=False,
    rich_markup_mode="rich",
)
console = Console()

BANNER = """[bold red]
  ___    ___    _   _   ____
 / _ \\  / __|  | | | | |  _ \\
| (_) | \\__ \\  | |_| | | |_) |
 \\__,_| |___/   \\___/  |_|__/
[/bold red][dim]  Autonomous Security Research Agent[/dim]
"""


def _banner() -> None:
    console.print(BANNER)


def _auth_gate(authorized: bool) -> None:
    if not authorized:
        console.print(Panel(
            Text(
                "⛔  Active scanning requires explicit authorization.\n\n"
                "    Pass --authorized / -y to confirm you own or have written\n"
                "    permission to test this target.",
                justify="center",
            ),
            border_style="bold red",
            title="Authorization Required",
        ))
        raise typer.Exit(1)


# ---------------------------------------------------------------------------
# enum
# ---------------------------------------------------------------------------

@app.command()
def enum(
    target: str = typer.Argument(..., help="Target domain or URL (e.g. example.com)"),
    project: str = typer.Option("", "--project", "-p", help="Project folder name."),
    resume: bool = typer.Option(False, "--resume", "-r", help="Resume an existing scan."),
    skip_brute: bool = typer.Option(False, "--skip-brute", help="Passive sources only, skip gobuster DNS."),
    skip_dirs: bool = typer.Option(False, "--skip-dirs", help="Skip directory enumeration."),
    wordlist_subs: Optional[Path] = typer.Option(None, "--wl-subs", help="Custom subdomain wordlist."),
    wordlist_dirs: Optional[Path] = typer.Option(None, "--wl-dirs", help="Custom directory wordlist."),
    threads: int = typer.Option(50, "--threads", "-t", help="Gobuster thread count."),
    timeout: int = typer.Option(10, "--timeout", help="Per-request timeout (seconds)."),
    extensions: str = typer.Option(
        "php,html,js,json,txt,bak,zip,xml,env",
        "--ext", help="File extensions (comma-separated).",
    ),
    authorized: bool = typer.Option(False, "--authorized", "-y", help="Confirm authorization."),
) -> None:
    """
    Full enumeration pipeline against a target domain.

    Phases: passive subdomain gathering → wildcard detection → DNS brute force
    → liveness probing → directory enumeration.

    All results are persisted to [bold]~/asur-projects/<project>/asur.db[/bold].

    Example:
      asur enum example.com --authorized -p my_project
    """
    _banner()
    _auth_gate(authorized)

    t = Target(raw=target, authorized=True)
    if project:
        t.project = project

    console.print(Panel(
        f"[cyan]Target:[/cyan]  {t.base_url}\n"
        f"[cyan]Project:[/cyan] {t.project}\n"
        f"[cyan]Resume:[/cyan]  {resume}\n"
        f"[cyan]Skip brute:[/cyan] {skip_brute}  |  [cyan]Skip dirs:[/cyan] {skip_dirs}",
        title="[bold green]Asur :: Enumeration Pipeline[/bold green]",
        border_style="green",
    ))

    paths = init_project(t.project)
    log.info(f"Project: {paths['root']}")

    from asur.modules.pipeline import run_pipeline

    result = run_pipeline(
        target=t,
        paths=paths,
        resume=resume,
        skip_brute=skip_brute,
        skip_dirs=skip_dirs,
        wordlist_subs=wordlist_subs,
        wordlist_dirs=wordlist_dirs,
        threads=threads,
        timeout=timeout,
        extensions=extensions,
    )

    console.print(Panel(
        f"[green]Total subdomains:[/green]   {len(result.subdomains)}\n"
        f"[green]Live hosts:[/green]        {len(result.live_hosts)}\n"
        f"[green]Paths found:[/green]       {len(result.paths)}\n\n"
        f"[dim]Database:[/dim]  {result.db_path}\n"
        f"[dim]Run [bold]asur show {t.project}[/bold] to view results[/dim]",
        title="[bold green]Done[/bold green]",
        border_style="green",
    ))


# ---------------------------------------------------------------------------
# checks
# ---------------------------------------------------------------------------

@app.command()
def checks(
    target: str = typer.Argument(..., help="Target URL (e.g. https://example.com)"),
    project: str = typer.Option("", "--project", "-p", help="Project folder name."),
    checks_dir: Optional[Path] = typer.Option(None, "--checks-dir", help="Custom checks directory."),
    authorized: bool = typer.Option(False, "--authorized", "-y", help="Confirm authorization."),
) -> None:
    """
    Run YAML-based vulnerability checks against a live target URL.

    Checks are loaded from [bold]asur/checks/*.yaml[/bold] (Nuclei-style templates).
    Drop new .yaml files into that directory to extend coverage.

    Example:
      asur checks https://example.com --authorized -p my_project
    """
    _banner()
    _auth_gate(authorized)

    t = Target(raw=target, authorized=True)
    if project:
        t.project = project

    paths = init_project(t.project)
    db_path = paths["root"] / "asur.db"

    from asur.core.persister import ScanPersister
    from asur.modules.check_runner import CheckRunner

    persister = ScanPersister(db_path)
    scan_id = persister.resume_scan(t.domain, t.project)
    if scan_id is None:
        scan_id = persister.init_scan(t.domain, t.project, authorized=True)

    cdir = checks_dir or (ASUR_ROOT / "checks")
    runner = CheckRunner(
        checks_dir=cdir,
        persister=persister,
        scan_id=scan_id,
    )
    count = runner.load_checks()
    if count == 0:
        log.warn("No checks loaded — nothing to run.")
        raise typer.Exit(0)

    console.print(Panel(
        f"[cyan]Target:[/cyan]  {t.base_url}\n"
        f"[cyan]Checks:[/cyan]  {count} loaded from {cdir}",
        title="[bold yellow]Asur :: YAML Checks[/bold yellow]",
        border_style="yellow",
    ))

    findings = asyncio.run(runner.run_against(t.base_url))

    if findings:
        tbl = Table(title="Findings", show_lines=True)
        tbl.add_column("Severity", style="bold", width=10)
        tbl.add_column("Title")
        tbl.add_column("URL")
        for f in findings:
            sev = f["severity"]
            colour = {"critical": "red", "high": "red", "medium": "yellow", "low": "cyan", "info": "dim"}.get(sev, "white")
            tbl.add_row(f"[{colour}]{sev.upper()}[/{colour}]", f["title"], f["url"])
        console.print(tbl)
    else:
        console.print("[dim]No findings triggered by bundled checks.[/dim]")


# ---------------------------------------------------------------------------
# show
# ---------------------------------------------------------------------------

@app.command()
def show(
    project: str = typer.Argument(..., help="Project folder name to display."),
) -> None:
    """
    Display results from an existing project's SQLite database.

    Shows scan metadata, findings by severity, live subdomains, and top paths.

    Example:
      asur show my_project
    """
    from asur.core.config import PROJECTS_BASE
    from asur.core.persister import ScanPersister

    db_path = PROJECTS_BASE / project / "asur.db"
    if not db_path.exists():
        console.print(f"[red]No database found at {db_path}[/red]")
        raise typer.Exit(1)

    persister = ScanPersister(db_path)

    # Find the most recent scan
    conn = persister._conn
    row = conn.execute(
        "SELECT id, domain, status, start_time FROM scan_meta ORDER BY id DESC LIMIT 1"
    ).fetchone()
    if not row:
        console.print("[red]No scans in database.[/red]")
        raise typer.Exit(1)

    scan_id, domain, status, start_time = row
    summary = persister.get_summary(scan_id)
    import datetime
    started = datetime.datetime.fromtimestamp(start_time).strftime("%Y-%m-%d %H:%M:%S")

    _banner()

    # Metadata panel
    console.print(Panel(
        f"[cyan]Domain:[/cyan]   {domain}\n"
        f"[cyan]Status:[/cyan]   {status}\n"
        f"[cyan]Started:[/cyan]  {started}\n"
        f"[cyan]Project:[/cyan]  {project}",
        title=f"[bold green]Asur :: {project}[/bold green]",
        border_style="green",
    ))

    # Findings table
    fsev = summary.get("findings_by_severity", {})
    ftbl = Table(title="Findings by Severity", show_header=True)
    ftbl.add_column("Severity", style="bold")
    ftbl.add_column("Count", justify="right")
    for sev, colour in [("critical", "red"), ("high", "red"), ("medium", "yellow"), ("low", "cyan"), ("info", "dim")]:
        n = fsev.get(sev, 0)
        ftbl.add_row(f"[{colour}]{sev.upper()}[/{colour}]", str(n))
    console.print(ftbl)

    # Live subdomains
    subs = persister.get_subdomains(scan_id, live_only=True)
    if subs:
        stbl = Table(title=f"Live Subdomains ({len(subs)})", show_lines=True)
        stbl.add_column("Subdomain")
        stbl.add_column("IP")
        stbl.add_column("Status", justify="center")
        stbl.add_column("Title")
        stbl.add_column("Technologies")
        for s in subs:
            st = s.get("status_code", 0)
            sc = "green" if st == 200 else "yellow" if st in (301, 302) else "red"
            stbl.add_row(
                s["subdomain"],
                s.get("ip") or "-",
                f"[{sc}]{st}[/{sc}]",
                (s.get("title") or "-")[:50],
                ", ".join(s.get("technologies") or [])[:40],
            )
        console.print(stbl)

    # Top paths
    paths_data = persister.get_paths(scan_id)[:20]
    if paths_data:
        ptbl = Table(title=f"Top Paths (first {len(paths_data)})", show_lines=True)
        ptbl.add_column("URL")
        ptbl.add_column("Status", justify="center")
        ptbl.add_column("Size", justify="right")
        for p in paths_data:
            st = p.get("status_code", 0)
            sc = "green" if st == 200 else "yellow" if st in (301, 302, 307) else "red"
            ptbl.add_row(
                p["url"],
                f"[{sc}]{st}[/{sc}]",
                str(p.get("content_length") or 0),
            )
        console.print(ptbl)

    # All findings detail
    findings = persister.get_findings(scan_id)
    if findings:
        dfnd = Table(title=f"All Findings ({len(findings)})", show_lines=True)
        dfnd.add_column("Severity", width=10)
        dfnd.add_column("Category")
        dfnd.add_column("Title")
        dfnd.add_column("URL")
        for f in findings:
            sev = f.get("severity", "info")
            colour = {"critical": "red", "high": "red", "medium": "yellow", "low": "cyan", "info": "dim"}.get(sev, "white")
            dfnd.add_row(
                f"[{colour}]{sev.upper()}[/{colour}]",
                f.get("category", ""),
                f.get("title", ""),
                (f.get("url") or "")[:60],
            )
        console.print(dfnd)


# ---------------------------------------------------------------------------
# scan / report stubs
# ---------------------------------------------------------------------------

@app.command()
def scan(
    target: str = typer.Argument(..., help="Target domain or URL."),
    project: str = typer.Option("", "--project", "-p"),
    authorized: bool = typer.Option(False, "--authorized", "-y"),
) -> None:
    """(Coming soon) Full DAST pipeline: enum + checks + report in one command."""
    _banner()
    console.print("[yellow]Full scan not yet implemented. Use `asur enum` then `asur checks`.[/yellow]")


@app.command()
def report(
    project: str = typer.Argument(..., help="Project folder name."),
    fmt: str = typer.Option("html", "--format", "-f", help="Output format: html | json | md"),
) -> None:
    """(Coming soon) Generate formatted report from an existing project."""
    _banner()
    console.print("[yellow]Report generation not yet implemented. Use `asur show` for terminal view.[/yellow]")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    app()


if __name__ == "__main__":
    main()
