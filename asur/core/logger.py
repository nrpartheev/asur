"""
asur.core.logger
Structured console output using Rich. All modules import `log` from here.
"""
from __future__ import annotations

from rich.console import Console
from rich.theme import Theme

_theme = Theme({
    "info":    "cyan",
    "success": "bold green",
    "warn":    "bold yellow",
    "error":   "bold red",
    "find":    "bold magenta",
    "dim":     "dim white",
})

console = Console(theme=_theme)


def info(msg: str)    -> None: console.print(f"[info][*][/info] {msg}")
def success(msg: str) -> None: console.print(f"[success][+][/success] {msg}")
def warn(msg: str)    -> None: console.print(f"[warn][!][/warn] {msg}")
def error(msg: str)   -> None: console.print(f"[error][✗][/error] {msg}")
def find(msg: str)    -> None: console.print(f"[find][→][/find] {msg}")
def dim(msg: str)     -> None: console.print(f"[dim]{msg}[/dim]")

# Convenience alias
log = console.log
