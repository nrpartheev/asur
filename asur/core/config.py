"""
asur.core.config
Global configuration, path resolution, and default settings.
"""
from __future__ import annotations

import os
from pathlib import Path

# ---------------------------------------------------------------------------
# Package-level paths
# ---------------------------------------------------------------------------
ASUR_ROOT = Path(__file__).parent.parent  # …/asur/
WORDLISTS_DIR = ASUR_ROOT / "wordlists"

# Default bundled wordlists (shipped with the package)
DEFAULT_SUBDOMAINS_WORDLIST = WORDLISTS_DIR / "subdomains.txt"
DEFAULT_DIRS_WORDLIST = WORDLISTS_DIR / "directories.txt"

# SecLists fallback paths (populated by most Kali / Parrot / Homebrew installs)
SECLISTS_CANDIDATES = [
    Path("/usr/share/seclists"),
    Path("/opt/homebrew/share/seclists"),
    Path(os.path.expanduser("~/tools/SecLists")),
    Path("/usr/share/SecLists"),
]

# ---------------------------------------------------------------------------
# Gobuster defaults
# ---------------------------------------------------------------------------
GOBUSTER_THREADS_DEFAULT = 50
GOBUSTER_TIMEOUT_DEFAULT = 10          # seconds per request
GOBUSTER_DNS_RESOLVER = "8.8.8.8"     # fallback resolver for DNS mode

# ---------------------------------------------------------------------------
# Project folder layout
# Every scan is scoped to a user-named project folder.
# ---------------------------------------------------------------------------
PROJECTS_BASE = Path(os.path.expanduser("~/asur-projects"))

def project_path(project_name: str) -> Path:
    """Return the root path for a named project, creating it if needed."""
    p = PROJECTS_BASE / project_name
    p.mkdir(parents=True, exist_ok=True)
    return p

PROJECT_LAYOUT = {
    "recon":       "recon",           # subdomain + DNS results
    "discovery":   "discovery",       # directory / path enumeration
    "vulns":       "vulns",           # vulnerability findings
    "screenshots": "screenshots",     # eyewitness / headless renders
    "report":      "report",          # final HTML / JSON / MD reports
    "logs":        "logs",            # raw gobuster / tool logs
}

def init_project(project_name: str) -> dict[str, Path]:
    """Create the full folder layout for a project and return a path map."""
    root = project_path(project_name)
    paths: dict[str, Path] = {"root": root}
    for key, subdir in PROJECT_LAYOUT.items():
        sub = root / subdir
        sub.mkdir(parents=True, exist_ok=True)
        paths[key] = sub
    return paths
