"""
asur.modules.pipeline
Orchestrated enumeration pipeline: passive sources → wildcard detection →
DNS brute force (gobuster) → liveness probing → directory enumeration,
with all state persisted to the project's asur.db via ScanPersister.

The CLI's `enum` command is a thin wrapper around run_pipeline().
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from asur.core import logger as log
from asur.core.liveness import LiveHost, probe_liveness
from asur.core.passive_sources import gather_passive
from asur.core.persister import ScanPersister
from asur.core.target import Target
from asur.core.wildcard import detect_wildcards, filter_wildcards
from asur.modules.enumeration import enumerate_directories, enumerate_subdomains

DB_NAME = "asur.db"


@dataclass
class PipelineResult:
    scan_id: int
    db_path: Path
    subdomains: list[str] = field(default_factory=list)
    live_hosts: list[LiveHost] = field(default_factory=list)
    paths: list[dict] = field(default_factory=list)
    resumed: bool = False


def _persist_subdomains(
    persister: ScanPersister, scan_id: int, subs: list[str], source: str
) -> None:
    for sub in subs:
        persister.add_subdomain(scan_id, sub, source)


def _probe_and_persist(
    persister: ScanPersister, scan_id: int, subdomains: list[str]
) -> list[LiveHost]:
    log.info(f"Probing liveness for {len(subdomains)} subdomain(s) …")
    live = asyncio.run(probe_liveness(subdomains))
    for host in live:
        persister.mark_subdomain_live(
            scan_id,
            host.subdomain,
            ip=host.ip or "-",
            status_code=host.status_code or 0,
            title=host.title,
            technologies=host.technologies,
        )
    log.success(f"Live hosts: {len(live)}/{len(subdomains)}")
    return live


def _enumerate_dirs(
    persister: ScanPersister,
    scan_id: int,
    target: Target,
    paths: dict[str, Path],
    live_hosts: list[LiveHost],
    wordlist: Optional[Path],
    threads: int,
    timeout: int,
    extensions: str,
) -> list[dict]:
    # Enumerate the primary host plus each live subdomain (capped for sanity).
    urls = [target.base_url] + [h.url for h in live_hosts][:5]
    discovered: list[dict] = []
    for url in urls:
        entries = enumerate_directories(
            target=target,
            paths=paths,
            url=url,
            wordlist=wordlist,
            threads=threads,
            timeout=timeout,
            extensions=extensions,
        )
        for entry in entries:
            persister.add_path(
                scan_id,
                url=entry["url"],
                status_code=entry.get("status", 0),
                content_length=entry.get("size", 0),
                content_type="",
            )
            discovered.append(entry)
    return discovered


def run_pipeline(
    target: Target,
    paths: dict[str, Path],
    resume: bool = False,
    skip_brute: bool = False,
    skip_dirs: bool = False,
    wordlist_subs: Optional[Path] = None,
    wordlist_dirs: Optional[Path] = None,
    threads: int = 50,
    timeout: int = 10,
    extensions: str = "php,html,js,json,txt,bak,zip,xml,env",
) -> PipelineResult:
    """
    Run the full enumeration pipeline for `target` inside the project
    described by `paths` (as returned by asur.core.config.init_project).

    resume=True reuses the existing scan_id when asur.db is already present.
    skip_brute=True restricts subdomain discovery to passive sources.
    skip_dirs=True skips directory enumeration entirely.
    """
    db_path = paths["root"] / DB_NAME
    persister = ScanPersister(db_path)

    # -- scan lifecycle -----------------------------------------------------
    scan_id: Optional[int] = None
    resumed = False
    if resume and db_path.exists():
        scan_id = persister.resume_scan(target.domain, target.project)
        if scan_id is not None:
            resumed = True
            log.info(f"Resuming scan {scan_id} for {target.domain}")
        else:
            log.warn("No previous scan found in asur.db — starting fresh")
    if not resumed:
        scan_id = persister.init_scan(
            target.domain, target.project, authorized=True
        )

    # -- 1. passive subdomain enumeration ----------------------------------
    log.info("Phase 1/4: passive subdomain enumeration")
    passive = asyncio.run(gather_passive(target.domain))
    subdomains: set[str] = set(passive.get("merged", []))
    _persist_subdomains(persister, scan_id, sorted(subdomains), "passive")

    # -- 2. active DNS brute force (gobuster) --------------------------------
    if skip_brute:
        log.info("Phase 2/4: DNS brute force skipped (--skip-brute)")
    else:
        log.info("Phase 2/4: DNS brute force (gobuster)")
        wildcards = asyncio.run(detect_wildcards(target.domain))
        try:
            brute = enumerate_subdomains(
                target=target,
                paths=paths,
                wordlist=wordlist_subs,
                threads=threads,
                timeout=timeout,
            )
            brute = filter_wildcards(brute, wildcard_domains=wildcards)
            subdomains.update(brute)
            _persist_subdomains(persister, scan_id, brute, "gobuster-dns")
        except (RuntimeError, FileNotFoundError) as exc:
            log.warn(f"DNS brute force unavailable: {exc}")

    # -- 3. liveness probing --------------------------------------------------
    log.info("Phase 3/4: liveness probing")
    ordered = sorted(subdomains)
    live_hosts = _probe_and_persist(persister, scan_id, ordered)

    # -- 4. directory enumeration ---------------------------------------------
    if skip_dirs:
        log.info("Phase 4/4: directory enumeration skipped (--skip-dirs)")
        discovered: list[dict] = []
    else:
        log.info("Phase 4/4: directory enumeration (gobuster)")
        try:
            discovered = _enumerate_dirs(
                persister, scan_id, target, paths, live_hosts,
                wordlist=wordlist_dirs,
                threads=threads,
                timeout=timeout,
                extensions=extensions,
            )
        except (RuntimeError, FileNotFoundError) as exc:
            log.warn(f"Directory enumeration unavailable: {exc}")
            discovered = []

    persister.complete_scan(scan_id)
    target.subdomains = ordered
    target.live_subdomains = [h.subdomain for h in live_hosts]
    target.directories = discovered
    target.save(target.state_path(paths["root"]))

    log.success(f"Pipeline complete — results in {db_path}")
    return PipelineResult(
        scan_id=scan_id,
        db_path=db_path,
        subdomains=ordered,
        live_hosts=live_hosts,
        paths=discovered,
        resumed=resumed,
    )
