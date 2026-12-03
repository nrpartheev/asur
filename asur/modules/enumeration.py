"""
asur.modules.enumeration
Subdomain enumeration (gobuster dns) + directory/path discovery (gobuster dir).

Both runners:
  • Stream gobuster stdout in real-time so progress is visible in the terminal.
  • Write raw output to <project>/logs/.
  • Parse results and append to the Target state.
  • Persist structured JSON to <project>/recon/ and <project>/discovery/.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Optional

from asur.core import logger as log
from asur.core.config import (
    DEFAULT_DIRS_WORDLIST,
    DEFAULT_SUBDOMAINS_WORDLIST,
    GOBUSTER_DNS_RESOLVER,
    GOBUSTER_THREADS_DEFAULT,
    GOBUSTER_TIMEOUT_DEFAULT,
    SECLISTS_CANDIDATES,
)
from asur.core.target import Target


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _require_gobuster() -> str:
    path = shutil.which("gobuster")
    if not path:
        raise RuntimeError(
            "gobuster not found on PATH. Install via: brew install gobuster  "
            "or  apt install gobuster"
        )
    return path


def _resolve_wordlist(override: Optional[Path], default: Path, seclists_subpath: str) -> Path:
    """Return the wordlist to use with a clear preference order:
    1. Explicit override (--wordlist flag)
    2. SecLists on the host system (best coverage)
    3. Bundled lightweight wordlist (always present)
    """
    if override and override.exists():
        return override
    for candidate in SECLISTS_CANDIDATES:
        p = candidate / seclists_subpath
        if p.exists():
            log.info(f"Using SecLists wordlist: {p}")
            return p
    if default.exists():
        return default
    raise FileNotFoundError(
        f"No wordlist found. Tried:\n  {default}\n  "
        + "\n  ".join(str(c / seclists_subpath) for c in SECLISTS_CANDIDATES)
    )


def _run_gobuster(
    cmd: list[str],
    log_file: Path,
    label: str,
) -> list[str]:
    """Run gobuster, stream stdout to terminal and log file, return lines."""
    log.info(f"Starting {label} …")
    log.dim(f"  cmd: {' '.join(cmd)}")

    lines: list[str] = []
    with open(log_file, "w") as lf:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        for line in proc.stdout:          # type: ignore[union-attr]
            stripped = line.rstrip()
            lf.write(stripped + "\n")
            lines.append(stripped)
            # Only print non-noise lines
            if stripped and not stripped.startswith("=") and "Progress:" not in stripped:
                log.dim(f"  {stripped}")
        proc.wait()

    if proc.returncode not in (0, 1):    # gobuster exits 1 on "nothing found"
        log.warn(f"{label} exited with code {proc.returncode} — check {log_file}")
    return lines


# ---------------------------------------------------------------------------
# Subdomain enumeration  (gobuster dns)
# ---------------------------------------------------------------------------

def _parse_dns_lines(lines: list[str]) -> list[str]:
    """Extract discovered subdomains from gobuster dns output."""
    found: list[str] = []
    # Lines look like:  Found: api.example.com
    pattern = re.compile(r"^Found:\s+(.+)$", re.IGNORECASE)
    for line in lines:
        m = pattern.match(line.strip())
        if m:
            found.append(m.group(1).strip())
    return found


def enumerate_subdomains(
    target: Target,
    paths: dict[str, Path],
    wordlist: Optional[Path] = None,
    threads: int = GOBUSTER_THREADS_DEFAULT,
    timeout: int = GOBUSTER_TIMEOUT_DEFAULT,
    extra_args: Optional[list[str]] = None,
) -> list[str]:
    """
    Run gobuster dns against target.domain.
    Populates target.subdomains and writes:
      <project>/recon/subdomains.json
      <project>/logs/gobuster_dns.log
    Returns the list of discovered subdomains.
    """
    gobuster = _require_gobuster()
    wl = _resolve_wordlist(
        wordlist,
        DEFAULT_SUBDOMAINS_WORDLIST,
        "Discovery/DNS/subdomains-top1million-5000.txt",
    )

    log_file = paths["logs"] / "gobuster_dns.log"
    output_file = paths["recon"] / "subdomains_raw.txt"

    cmd = [
        gobuster, "dns",
        "-d", target.domain,
        "-w", str(wl),
        "-t", str(threads),
        "--timeout", f"{timeout}s",
        "-r", GOBUSTER_DNS_RESOLVER,
        "--no-color",
        "-o", str(output_file),
    ]
    if extra_args:
        cmd.extend(extra_args)

    start = time.time()
    lines = _run_gobuster(cmd, log_file, f"subdomain enum [{target.domain}]")
    elapsed = time.time() - start

    subdomains = _parse_dns_lines(lines)

    # Deduplicate and merge into target state
    existing = set(target.subdomains)
    new_subs = [s for s in subdomains if s not in existing]
    target.subdomains.extend(new_subs)

    # Write structured JSON
    result = {
        "domain": target.domain,
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "wordlist": str(wl),
        "elapsed_seconds": round(elapsed, 1),
        "count": len(target.subdomains),
        "subdomains": sorted(target.subdomains),
    }
    out_path = paths["recon"] / "subdomains.json"
    out_path.write_text(json.dumps(result, indent=2))

    if new_subs:
        log.success(f"Found {len(new_subs)} subdomains → {out_path}")
        for sub in sorted(new_subs):
            log.find(sub)
    else:
        log.warn("No subdomains found (try a larger wordlist or --no-error flag)")

    return target.subdomains


# ---------------------------------------------------------------------------
# Directory / path enumeration  (gobuster dir)
# ---------------------------------------------------------------------------

_STATUS_RE = re.compile(
    r"^(?P<url>https?://\S+)\s+\(Status:\s*(?P<status>\d+)\)\s+\[Size:\s*(?P<size>\d+)\]",
    re.IGNORECASE,
)


def _parse_dir_lines(lines: list[str], base_url: str) -> list[dict]:
    """Extract discovered paths from gobuster dir output."""
    found: list[dict] = []
    for line in lines:
        m = _STATUS_RE.match(line.strip())
        if m:
            found.append({
                "url":    m.group("url"),
                "status": int(m.group("status")),
                "size":   int(m.group("size")),
            })
            continue
        # Fallback for older gobuster that prints bare paths
        # e.g.:   /admin                (Status: 200) [Size: 4321]
        bare = re.match(
            r"^(?P<path>/\S*)\s+\(Status:\s*(?P<status>\d+)\)\s+\[Size:\s*(?P<size>\d+)\]",
            line.strip(),
        )
        if bare:
            found.append({
                "url":    base_url.rstrip("/") + bare.group("path"),
                "status": int(bare.group("status")),
                "size":   int(bare.group("size")),
            })
    return found


def enumerate_directories(
    target: Target,
    paths: dict[str, Path],
    url: Optional[str] = None,
    wordlist: Optional[Path] = None,
    threads: int = GOBUSTER_THREADS_DEFAULT,
    timeout: int = GOBUSTER_TIMEOUT_DEFAULT,
    status_codes: str = "200,201,204,301,302,307,401,403,405,500",
    extensions: str = "php,html,js,json,txt,bak,zip,xml,env",
    extra_args: Optional[list[str]] = None,
) -> list[dict]:
    """
    Run gobuster dir against target.base_url (or a specific URL).
    Populates target.directories and writes:
      <project>/discovery/directories.json
      <project>/logs/gobuster_dir.log
    Returns the list of discovered path dicts.
    """
    gobuster = _require_gobuster()
    wl = _resolve_wordlist(
        wordlist,
        DEFAULT_DIRS_WORDLIST,
        "Discovery/Web-Content/common.txt",
    )

    scan_url = url or target.base_url
    log_file = paths["logs"] / "gobuster_dir.log"

    # Unique output file per URL — prevents scans overwriting each other
    import hashlib as _hashlib
    url_slug = _hashlib.md5(scan_url.encode()).hexdigest()[:8]
    output_file = paths["discovery"] / f"directories_raw_{url_slug}.txt"

    cmd = [
        gobuster, "dir",
        "-u", scan_url,
        "-w", str(wl),
        "-t", str(threads),
        "--timeout", f"{timeout}s",
        # Gobuster 3.6+ sets --status-codes-blacklist=404 by default.
        # Passing -s conflicts with that default. Fix: clear the blacklist
        # with -b "" and use -s for the codes we want, OR just drop -s and
        # only use -b to block 404 (cleaner for 3.6+).
        "-b", "404,429",   # blacklist — everything else passes through
        "-x", extensions,
        "--no-color",
        "-o", str(output_file),
    ]
    if extra_args:
        cmd.extend(extra_args)

    start = time.time()
    lines = _run_gobuster(cmd, log_file, f"dir enum [{scan_url}]")
    elapsed = time.time() - start

    new_entries = _parse_dir_lines(lines, scan_url)

    # Merge deduplicating by URL
    existing_urls = {d["url"] for d in target.directories}
    for entry in new_entries:
        if entry["url"] not in existing_urls:
            target.directories.append(entry)
            existing_urls.add(entry["url"])

    # Write structured JSON
    result = {
        "target_url": scan_url,
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "wordlist": str(wl),
        "extensions": extensions,
        "elapsed_seconds": round(elapsed, 1),
        "count": len(target.directories),
        "paths": sorted(target.directories, key=lambda x: x["url"]),
    }
    out_path = paths["discovery"] / "directories.json"
    out_path.write_text(json.dumps(result, indent=2))

    if new_entries:
        log.success(f"Found {len(new_entries)} paths → {out_path}")
        for entry in sorted(new_entries, key=lambda x: x["url"]):
            status = entry["status"]
            colour = "green" if status == 200 else "yellow" if status in (301, 302, 307) else "red"
            log.find(f"[{colour}]{status}[/{colour}]  {entry['url']}  ({entry['size']} bytes)")
    else:
        log.warn("No paths found (try a larger wordlist or add more extensions)")

    return target.directories
