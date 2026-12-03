"""
asur.core.persister
SQLite-backed scan state persister, inspired by Wapiti's SqlPersister.

Replaces the JSON-based finding store in Target. All scan state
(subdomains, paths, findings) is persisted to a single SQLite database.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Optional

from asur.core.logger import info, warn

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scan_meta (
    id INTEGER PRIMARY KEY,
    domain TEXT NOT NULL,
    project TEXT NOT NULL,
    start_time REAL,
    status TEXT DEFAULT 'running',
    authorized INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS subdomains (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER REFERENCES scan_meta(id),
    subdomain TEXT NOT NULL,
    source TEXT,
    is_live INTEGER DEFAULT 0,
    ip TEXT,
    status_code INTEGER,
    title TEXT,
    technologies TEXT,
    discovered_at REAL DEFAULT (unixepoch()),
    UNIQUE(scan_id, subdomain)
);

CREATE TABLE IF NOT EXISTS paths (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER REFERENCES scan_meta(id),
    url TEXT NOT NULL,
    status_code INTEGER,
    content_length INTEGER,
    content_type TEXT,
    discovered_at REAL DEFAULT (unixepoch()),
    UNIQUE(scan_id, url)
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER REFERENCES scan_meta(id),
    severity TEXT NOT NULL,
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    url TEXT,
    parameter TEXT,
    evidence TEXT,
    detail TEXT,
    module TEXT,
    discovered_at REAL DEFAULT (unixepoch()),
    confirmed INTEGER DEFAULT 0
);
"""


class ScanPersister:
    """Persists scan state (subdomains, paths, findings) to SQLite."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self.conn = sqlite3.connect(
            self.db_path, check_same_thread=False
        )
        self.conn.row_factory = sqlite3.Row
        with self._lock:
            self.conn.executescript(_SCHEMA)
        self.conn.execute("PRAGMA foreign_keys = ON")

    # -- lifecycle ---------------------------------------------------------

    def init_scan(self, domain: str, project: str, authorized: bool) -> int:
        cur = self.conn.execute(
            "SELECT id, status FROM scan_meta WHERE domain = ? AND project = ? "
            "ORDER BY id DESC LIMIT 1",
            (domain, project),
        )
        row = cur.fetchone()
        if row is not None and row["status"] != "complete":
            warn(f"Resuming incomplete scan {row['id']} for {domain}")
            return int(row["id"])

        with self._lock:
            cur = self.conn.execute(
                "INSERT INTO scan_meta (domain, project, start_time, status, authorized) "
                "VALUES (?, ?, ?, 'running', ?)",
                (domain, project, time.time(), int(authorized)),
            )
            self.conn.commit()
        scan_id = int(cur.lastrowid)
        info(f"Initialized scan {scan_id} for {domain} (project: {project})")
        return scan_id

    def resume_scan(self, domain: str, project: str) -> Optional[int]:
        cur = self.conn.execute(
            "SELECT id FROM scan_meta WHERE domain = ? AND project = ? "
            "ORDER BY id DESC LIMIT 1",
            (domain, project),
        )
        row = cur.fetchone()
        if row is None:
            return None
        return int(row["id"])

    def complete_scan(self, scan_id: int) -> None:
        with self._lock:
            self.conn.execute(
                "UPDATE scan_meta SET status = 'complete' WHERE id = ?",
                (scan_id,),
            )
            self.conn.commit()
        info(f"Scan {scan_id} marked complete")

    # -- subdomains --------------------------------------------------------

    def add_subdomain(self, scan_id: int, subdomain: str, source: str) -> None:
        with self._lock:
            self.conn.execute(
                "INSERT OR IGNORE INTO subdomains (scan_id, subdomain, source) "
                "VALUES (?, ?, ?)",
                (scan_id, subdomain, source),
            )
            self.conn.commit()

    def mark_subdomain_live(
        self,
        scan_id: int,
        subdomain: str,
        ip: str,
        status_code: int,
        title: str,
        technologies: list[str],
    ) -> None:
        with self._lock:
            self.conn.execute(
                "INSERT OR IGNORE INTO subdomains (scan_id, subdomain) VALUES (?, ?)",
                (scan_id, subdomain),
            )
            self.conn.execute(
                "UPDATE subdomains SET is_live = 1, ip = ?, status_code = ?, "
                "title = ?, technologies = ? WHERE scan_id = ? AND subdomain = ?",
                (
                    ip,
                    status_code,
                    title,
                    json.dumps(technologies or []),
                    scan_id,
                    subdomain,
                ),
            )
            self.conn.commit()

    # -- paths -------------------------------------------------------------

    def add_path(
        self,
        scan_id: int,
        url: str,
        status_code: int,
        content_length: int,
        content_type: str,
    ) -> None:
        with self._lock:
            self.conn.execute(
                "INSERT OR IGNORE INTO paths "
                "(scan_id, url, status_code, content_length, content_type) "
                "VALUES (?, ?, ?, ?, ?)",
                (scan_id, url, status_code, content_length, content_type),
            )
            self.conn.commit()

    # -- findings ----------------------------------------------------------

    def add_finding(
        self,
        scan_id: int,
        severity: str,
        category: str,
        title: str,
        url: str,
        parameter: str,
        evidence: str,
        detail: str,
        module: str,
    ) -> None:
        with self._lock:
            self.conn.execute(
                "INSERT INTO findings "
                "(scan_id, severity, category, title, url, parameter, evidence, detail, module) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    scan_id,
                    severity,
                    category,
                    title,
                    url,
                    parameter,
                    evidence,
                    detail,
                    module,
                ),
            )
            self.conn.commit()

    # -- queries -----------------------------------------------------------

    def get_subdomains(self, scan_id: int, live_only: bool = False) -> list[dict]:
        query = "SELECT * FROM subdomains WHERE scan_id = ?"
        if live_only:
            query += " AND is_live = 1"
        query += " ORDER BY subdomain"
        rows = self.conn.execute(query, (scan_id,)).fetchall()
        result = []
        for row in rows:
            d = dict(row)
            if d.get("technologies"):
                try:
                    d["technologies"] = json.loads(d["technologies"])
                except (json.JSONDecodeError, TypeError):
                    d["technologies"] = []
            else:
                d["technologies"] = []
            result.append(d)
        return result

    def get_paths(self, scan_id: int) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM paths WHERE scan_id = ? ORDER BY url", (scan_id,)
        ).fetchall()
        return [dict(row) for row in rows]

    def get_findings(self, scan_id: int, min_severity: str = None) -> list[dict]:
        query = "SELECT * FROM findings WHERE scan_id = ?"
        params: list = [scan_id]
        if min_severity is not None:
            try:
                min_rank = SEVERITY_ORDER.index(min_severity.lower())
            except ValueError:
                min_rank = 0
            allowed = SEVERITY_ORDER[: min_rank + 1]
            placeholders = ", ".join("?" for _ in allowed)
            query += f" AND severity IN ({placeholders})"
            params.extend(allowed)
        query += " ORDER BY discovered_at"
        rows = self.conn.execute(query, params).fetchall()
        return [dict(row) for row in rows]

    def get_summary(self, scan_id: int) -> dict:
        meta = self.conn.execute(
            "SELECT domain, status FROM scan_meta WHERE id = ?", (scan_id,)
        ).fetchone()
        if meta is None:
            return {}

        subdomain_count = self.conn.execute(
            "SELECT COUNT(*) FROM subdomains WHERE scan_id = ?", (scan_id,)
        ).fetchone()[0]
        live_count = self.conn.execute(
            "SELECT COUNT(*) FROM subdomains WHERE scan_id = ? AND is_live = 1",
            (scan_id,),
        ).fetchone()[0]
        path_count = self.conn.execute(
            "SELECT COUNT(*) FROM paths WHERE scan_id = ?", (scan_id,)
        ).fetchone()[0]

        findings_by_severity = {sev: 0 for sev in SEVERITY_ORDER}
        for row in self.conn.execute(
            "SELECT severity, COUNT(*) AS n FROM findings "
            "WHERE scan_id = ? GROUP BY severity",
            (scan_id,),
        ).fetchall():
            sev = row["severity"]
            if sev in findings_by_severity:
                findings_by_severity[sev] = row["n"]

        return {
            "domain": meta["domain"],
            "status": meta["status"],
            "subdomain_count": subdomain_count,
            "live_subdomain_count": live_count,
            "path_count": path_count,
            "findings_by_severity": findings_by_severity,
        }

    def close(self) -> None:
        with self._lock:
            self.conn.close()
