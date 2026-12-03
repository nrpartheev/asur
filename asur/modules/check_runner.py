"""
asur.modules.check_runner
YAML-based vulnerability check engine — inspired by Nuclei's template system.

Checks live in asur/checks/*.yaml. Each is a self-contained description of:
  - what path to probe
  - what to match in the response
  - what severity / category to report

New checks can be dropped into the checks/ directory with zero code changes.
"""
from __future__ import annotations

import asyncio
import re
from pathlib import Path
from typing import Optional

import httpx
import yaml

from asur.core import logger as log
from asur.core.persister import ScanPersister

# ---------------------------------------------------------------------------
# Check template schema (parsed from YAML)
# ---------------------------------------------------------------------------

class CheckMatcher:
    def __init__(self, spec: dict) -> None:
        self.type: str = spec.get("type", "word")          # word | status | regex
        self.part: str = spec.get("part", "body")          # body | headers | status_line
        self.words: list[str] = spec.get("words", [])
        self.status: list[int] = spec.get("status", [])
        self.regex: str = spec.get("regex", "")
        self.case_sensitive: bool = spec.get("case_sensitive", False)

    def matches(self, response: httpx.Response) -> bool:
        body = response.text
        headers_str = "\n".join(f"{k}: {v}" for k, v in response.headers.items())

        if self.part == "body":
            target_text = body
        elif self.part == "headers":
            target_text = headers_str
        elif self.part == "status_line":
            target_text = str(response.status_code)
        else:
            target_text = body + "\n" + headers_str

        if not self.case_sensitive:
            target_text_ci = target_text.lower()
        else:
            target_text_ci = target_text

        if self.type == "word":
            for word in self.words:
                w = word if self.case_sensitive else word.lower()
                if w not in target_text_ci:
                    return False
            return bool(self.words)

        if self.type == "status":
            return response.status_code in self.status

        if self.type == "regex":
            flags = 0 if self.case_sensitive else re.IGNORECASE
            return bool(re.search(self.regex, target_text, flags))

        return False


class CheckExtractor:
    def __init__(self, spec: dict) -> None:
        self.regex: str = spec.get("regex", "")
        self.part: str = spec.get("part", "body")
        self.name: str = spec.get("name", "extracted")

    def extract(self, response: httpx.Response) -> list[str]:
        if self.part == "body":
            text = response.text
        elif self.part == "headers":
            text = "\n".join(f"{k}: {v}" for k, v in response.headers.items())
        else:
            text = response.text
        if not self.regex:
            return []
        return re.findall(self.regex, text, re.IGNORECASE)


class CheckTemplate:
    def __init__(self, data: dict) -> None:
        self.id: str = data.get("id", "unknown")
        info = data.get("info", {})
        self.name: str = info.get("name", self.id)
        self.severity: str = info.get("severity", "info")
        self.description: str = info.get("description", "")
        self.tags: list[str] = info.get("tags", [])
        self.category: str = info.get("category", "General")

        self.http_checks: list[dict] = data.get("http", [])

    def __repr__(self) -> str:
        return f"<Check {self.id} [{self.severity}]>"


# ---------------------------------------------------------------------------
# Check Runner
# ---------------------------------------------------------------------------

class CheckRunner:
    """Load YAML checks and run them against a target URL."""

    def __init__(
        self,
        checks_dir: Path,
        persister: ScanPersister,
        scan_id: int,
        timeout: int = 10,
        concurrency: int = 20,
    ) -> None:
        self.checks_dir = checks_dir
        self.persister = persister
        self.scan_id = scan_id
        self.timeout = timeout
        self.concurrency = concurrency
        self._checks: list[CheckTemplate] = []

    def load_checks(self) -> int:
        """Load all .yaml files from checks_dir. Returns count loaded."""
        self._checks = []
        if not self.checks_dir.exists():
            log.warn(f"Checks directory not found: {self.checks_dir}")
            return 0
        for yaml_file in sorted(self.checks_dir.glob("*.yaml")):
            try:
                with open(yaml_file) as fh:
                    data = yaml.safe_load(fh)
                if data:
                    self._checks.append(CheckTemplate(data))
            except Exception as exc:
                log.warn(f"Failed to load check {yaml_file.name}: {exc}")
        log.info(f"Loaded {len(self._checks)} checks from {self.checks_dir}")
        return len(self._checks)

    async def run_against(self, base_url: str) -> list[dict]:
        """Run all loaded checks against base_url. Returns triggered findings."""
        base_url = base_url.rstrip("/")
        findings: list[dict] = []
        sem = asyncio.Semaphore(self.concurrency)

        async with httpx.AsyncClient(
            timeout=self.timeout,
            follow_redirects=False,
            verify=False,
            headers={"User-Agent": "Asur Security Scanner/0.1"},
        ) as client:
            tasks = [
                self._run_check(check, base_url, client, sem, findings)
                for check in self._checks
            ]
            await asyncio.gather(*tasks)

        log.success(f"Checks complete: {len(findings)} findings on {base_url}")
        return findings

    async def _run_check(
        self,
        check: CheckTemplate,
        base_url: str,
        client: httpx.AsyncClient,
        sem: asyncio.Semaphore,
        findings: list[dict],
    ) -> None:
        async with sem:
            for http_spec in check.http_checks:
                method = http_spec.get("method", "GET").upper()
                path = http_spec.get("path", "/")
                url = base_url + path
                matchers = [CheckMatcher(m) for m in http_spec.get("matchers", [])]
                extractors = [CheckExtractor(e) for e in http_spec.get("extract", [])]
                condition = http_spec.get("matcher_condition", "and").lower()
                extra_headers = http_spec.get("headers", {})

                try:
                    resp = await client.request(
                        method,
                        url,
                        headers=extra_headers,
                    )
                except Exception:
                    continue

                # Evaluate matchers
                results = [m.matches(resp) for m in matchers]
                if not results:
                    continue
                matched = all(results) if condition == "and" else any(results)
                if not matched:
                    continue

                # Extract additional info
                extracted: dict[str, list[str]] = {}
                for ext in extractors:
                    vals = ext.extract(resp)
                    if vals:
                        extracted[ext.name] = vals

                evidence = f"HTTP {resp.status_code} {url}"
                if extracted:
                    evidence += " | " + "; ".join(
                        f"{k}={v[0]}" for k, v in extracted.items()
                    )

                finding = {
                    "check_id": check.id,
                    "title": check.name,
                    "severity": check.severity,
                    "category": check.category,
                    "url": url,
                    "evidence": evidence,
                    "detail": check.description,
                }
                findings.append(finding)

                self.persister.add_finding(
                    scan_id=self.scan_id,
                    severity=check.severity,
                    category=check.category,
                    title=check.name,
                    url=url,
                    parameter="",
                    evidence=evidence,
                    detail=check.description,
                    module=f"check:{check.id}",
                )

                colour = {
                    "critical": "bold red",
                    "high": "red",
                    "medium": "yellow",
                    "low": "cyan",
                    "info": "dim",
                }.get(check.severity, "white")
                log.find(
                    f"[{colour}][{check.severity.upper()}][/{colour}]"
                    f"  {check.name}  →  {url}"
                )
                # Only fire once per check per base_url
                break
