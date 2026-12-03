"""
asur.core.target
Target model — central state object carried through an entire scan session.
Serialises to / deserialises from JSON so the agent loop can persist and
resume state across module calls.
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse


@dataclass
class Target:
    # Core identity
    raw: str                              # exactly as the user typed it
    domain: str = ""                      # apex domain, e.g. example.com
    scheme: str = "https"                 # http | https
    base_url: str = ""                    # scheme://domain
    ip: Optional[str] = None             # resolved IP (populated by recon)

    # Scan metadata
    project: str = ""                    # project/folder name
    start_time: float = field(default_factory=time.time)
    authorized: bool = False             # must be set True before any active scan

    # Accumulated findings (append-only during a scan)
    subdomains: list[str] = field(default_factory=list)
    live_subdomains: list[str] = field(default_factory=list)
    directories: list[dict] = field(default_factory=list)   # [{url, status, size}]
    technologies: list[str] = field(default_factory=list)
    findings: list[dict] = field(default_factory=list)      # [{severity, title, detail}]

    def __post_init__(self) -> None:
        raw = self.raw.strip().rstrip("/")
        # Normalise — accept bare domain, http://, or https://
        if "://" not in raw:
            raw = f"https://{raw}"
        parsed = urlparse(raw)
        self.scheme = parsed.scheme or "https"
        self.domain = parsed.netloc or parsed.path
        self.base_url = f"{self.scheme}://{self.domain}"
        if not self.project:
            self.project = self.domain.replace(".", "_")

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------
    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w") as fh:
            json.dump(asdict(self), fh, indent=2)

    @classmethod
    def load(cls, path: Path) -> "Target":
        with open(path) as fh:
            data = json.load(fh)
        obj = cls.__new__(cls)
        obj.__dict__.update(data)
        return obj

    def state_path(self, project_root: Path) -> Path:
        return project_root / "target.json"
