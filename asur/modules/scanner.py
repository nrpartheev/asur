"""
asur.modules.scanner
Full DAST scan orchestrator — chains all modules in dependency order:

  fingerprint → crawl → login detect → JWT analyze →
  SQLi probe → XSS probe → SSTI probe → AI analysis

Each phase is optional and respects --skip-* flags.
All findings are persisted to the project's SQLite database.
"""
from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from asur.core import logger as log
from asur.core.config import ASUR_ROOT
from asur.core.persister import ScanPersister
from asur.core.target import Target
from rich.console import Console
from rich.rule import Rule

console = Console()

# ---------------------------------------------------------------------------
# Scan options
# ---------------------------------------------------------------------------

@dataclass
class ScanOptions:
    skip_fingerprint: bool = False
    skip_crawl: bool = False
    skip_login: bool = False
    skip_jwt: bool = False
    skip_sqli: bool = False
    skip_xss: bool = False
    skip_ssti: bool = False
    skip_checks: bool = False
    skip_ai: bool = False

    max_pages: int = 50
    max_depth: int = 3
    threads: int = 50
    timeout: int = 10

    ai_backend: str = "ollama"
    ai_model: Optional[str] = None
    openai_api_key: Optional[str] = None
    anthropic_api_key: Optional[str] = None


@dataclass
class ScanResult:
    target: str
    scan_id: int
    db_path: Path
    tech_stack: str = ""
    forms_found: int = 0
    login_probed: bool = False
    jwt_findings: int = 0
    sqli_findings: int = 0
    xss_findings: int = 0
    ssti_findings: int = 0
    check_findings: int = 0
    ai_risk_score: int = 0
    ai_risk_level: str = "unknown"
    elapsed_seconds: float = 0.0
    errors: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------

async def run_full_scan(
    target: Target,
    paths: dict[str, Path],
    persister: ScanPersister,
    scan_id: int,
    opts: ScanOptions,
) -> ScanResult:
    result = ScanResult(target=target.base_url, scan_id=scan_id, db_path=paths["root"] / "asur.db")
    t0 = time.monotonic()

    def _phase(title: str) -> None:
        console.print(Rule(f"[bold cyan]{title}[/bold cyan]", style="cyan"))

    # ================================================================
    # Phase 1: Tech Fingerprinting
    # ================================================================
    _phase("Phase 1 — Tech Fingerprinting")
    techs = []
    if not opts.skip_fingerprint:
        try:
            from asur.modules.fingerprinter import fingerprint, format_stack, save_findings
            techs = await fingerprint(target.base_url, timeout=opts.timeout)
            result.tech_stack = format_stack(techs)
            log.success(f"Stack: {result.tech_stack or 'unknown'}")
            save_findings(persister, scan_id, target.base_url, techs)
        except Exception as exc:
            log.warn(f"Fingerprinting failed: {exc}")
            result.errors.append(f"fingerprint: {exc}")
    else:
        log.info("Fingerprinting skipped")

    # ================================================================
    # Phase 2: Web Crawl + Form Extraction
    # ================================================================
    _phase("Phase 2 — Crawl + Form Extraction")
    forms = []
    visited_urls: list[str] = []
    if not opts.skip_crawl:
        try:
            from asur.modules.crawler import crawl
            visited_urls, forms = await crawl(
                target.base_url,
                max_pages=opts.max_pages,
                max_depth=opts.max_depth,
                timeout=opts.timeout,
            )
            result.forms_found = len(forms)
            log.success(f"Crawled {len(visited_urls)} pages, found {len(forms)} forms")
        except Exception as exc:
            log.warn(f"Crawling failed: {exc}")
            result.errors.append(f"crawl: {exc}")
    else:
        log.info("Crawling skipped")

    # ================================================================
    # Phase 3: Login Detection + Probe
    # ================================================================
    _phase("Phase 3 — Login Detection")
    login_result = None
    jwt_tokens: list[str] = []
    if not opts.skip_login and forms:
        try:
            from asur.modules.login_detector import find_and_probe_login
            login_result = await find_and_probe_login(forms, target.base_url, timeout=opts.timeout)
            if login_result:
                result.login_probed = True
                log.success(
                    f"Login form found at {login_result.form.action} "
                    f"(status {login_result.response_status})"
                )
                # Collect any JWT tokens found
                for tok in login_result.auth_tokens:
                    if tok.get("type") == "jwt":
                        jwt_tokens.append(tok.get("value", ""))
                persister.add_finding(
                    scan_id=scan_id,
                    severity="info",
                    category="Authentication",
                    title="Login Form Detected",
                    url=login_result.form.action,
                    parameter="",
                    evidence=f"Status: {login_result.response_status} | Tokens: {len(login_result.auth_tokens)}",
                    detail=f"Raw request captured:\n{login_result.raw_request}",
                    module="login_detector",
                )
            else:
                log.info("No login form found")
        except Exception as exc:
            log.warn(f"Login detection failed: {exc}")
            result.errors.append(f"login: {exc}")
    else:
        log.info("Login detection skipped" if opts.skip_login else "No forms to test")

    # ================================================================
    # Phase 4: JWT Analysis
    # ================================================================
    _phase("Phase 4 — JWT Analysis")
    if not opts.skip_jwt and jwt_tokens:
        try:
            from asur.modules.jwt_analyzer import analyze_jwt
            for token in jwt_tokens[:3]:  # max 3 tokens
                jwt_findings = await analyze_jwt(
                    token=token,
                    test_endpoint=target.base_url,
                    persister=persister,
                    scan_id=scan_id,
                )
                confirmed = [f for f in jwt_findings if f.endpoint_accepted]
                result.jwt_findings += len(confirmed)
                if confirmed:
                    log.find(f"[red]{len(confirmed)} JWT vulnerabilities confirmed[/red]")
        except Exception as exc:
            log.warn(f"JWT analysis failed: {exc}")
            result.errors.append(f"jwt: {exc}")
    else:
        log.info("JWT analysis skipped (no tokens found)" if not jwt_tokens else "JWT analysis skipped")

    # ================================================================
    # Phase 5: SQLi Probing
    # ================================================================
    _phase("Phase 5 — SQL Injection Probing")
    if not opts.skip_sqli and forms:
        try:
            from asur.modules.sqli_prober import probe_sqli
            sqli_findings = await probe_sqli(
                forms=forms,
                persister=persister,
                scan_id=scan_id,
            )
            result.sqli_findings = len(sqli_findings)
        except Exception as exc:
            log.warn(f"SQLi probing failed: {exc}")
            result.errors.append(f"sqli: {exc}")
    else:
        log.info("SQLi probing skipped")

    # ================================================================
    # Phase 6: XSS Probing
    # ================================================================
    _phase("Phase 6 — XSS Probing")
    if not opts.skip_xss and forms:
        try:
            from asur.modules.xss_prober import probe_xss
            xss_findings = await probe_xss(
                forms=forms,
                base_url=target.base_url,
                urls_with_params=[u for u in visited_urls if "?" in u],
                persister=persister,
                scan_id=scan_id,
            )
            result.xss_findings = len(xss_findings)
        except Exception as exc:
            log.warn(f"XSS probing failed: {exc}")
            result.errors.append(f"xss: {exc}")
    else:
        log.info("XSS probing skipped")

    # ================================================================
    # Phase 7: SSTI Probing
    # ================================================================
    _phase("Phase 7 — SSTI Probing")
    if not opts.skip_ssti and forms:
        try:
            from asur.modules.ssti_prober import probe_ssti
            ssti_findings = await probe_ssti(
                forms=forms,
                base_url=target.base_url,
                persister=persister,
                scan_id=scan_id,
            )
            result.ssti_findings = len(ssti_findings)
        except Exception as exc:
            log.warn(f"SSTI probing failed: {exc}")
            result.errors.append(f"ssti: {exc}")
    else:
        log.info("SSTI probing skipped")

    # ================================================================
    # Phase 8: YAML Checks
    # ================================================================
    _phase("Phase 8 — YAML Checks")
    if not opts.skip_checks:
        try:
            from asur.modules.check_runner import CheckRunner
            runner = CheckRunner(
                checks_dir=ASUR_ROOT / "checks",
                persister=persister,
                scan_id=scan_id,
                timeout=opts.timeout,
            )
            count = runner.load_checks()
            if count:
                check_findings = await runner.run_against(target.base_url)
                result.check_findings = len(check_findings)
        except Exception as exc:
            log.warn(f"YAML checks failed: {exc}")
            result.errors.append(f"checks: {exc}")
    else:
        log.info("YAML checks skipped")

    # ================================================================
    # Phase 9: AI Analysis
    # ================================================================
    _phase("Phase 9 — AI Analysis")
    if not opts.skip_ai:
        try:
            from asur.modules.ai_analysis import LLMBackend, analyze_findings
            ai_result = await analyze_findings(
                target=target.base_url,
                scan_id=scan_id,
                persister=persister,
                backend=LLMBackend(opts.ai_backend),
                model=opts.ai_model,
                openai_api_key=opts.openai_api_key,
                anthropic_api_key=opts.anthropic_api_key,
                output_dir=paths["report"],
            )
            result.ai_risk_score = ai_result.risk_score
            result.ai_risk_level = ai_result.risk_level
        except Exception as exc:
            log.warn(f"AI analysis failed: {exc}")
            result.errors.append(f"ai: {exc}")
    else:
        log.info("AI analysis skipped")

    result.elapsed_seconds = time.monotonic() - t0
    return result
