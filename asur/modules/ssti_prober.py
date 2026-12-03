"""
asur.modules.ssti_prober
Server-Side Template Injection detection with engine identification.

Detection methodology from PayloadsAllTheThings + James Kettle's original research:
  1. Inject math expressions ({{7*7}}, ${7*7}, etc.)
  2. If rendered output (49) appears in response (and NOT in baseline) → SSTI confirmed
  3. Disambiguate engine via {{7*'7'}}: Jinja2 → '7777777', Twig → '49'
  4. SSTI is CRITICAL — any SSTI can typically be escalated to RCE
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

import httpx

from asur.core import logger as log
from asur.core.config import ASUR_ROOT
from asur.modules.crawler import Form

# ---------------------------------------------------------------------------
# Engine detection probes
# (payload, expected_output_substring, engine_name)
# ---------------------------------------------------------------------------
ENGINE_PROBES: list[tuple[str, str, str]] = [
    # Math expression rendered = confirmed SSTI
    ("{{7*7}}",        "49",       "jinja2_twig_pebble"),
    ("${7*7}",         "49",       "freemarker_velocity_el"),
    ("<%= 7*7 %>",     "49",       "erb_jsp"),
    ("{7*7}",          "49",       "smarty_twig"),
    ("#{7*7}",         "49",       "ruby_pebble"),
    ("*{7*7}",         "49",       "spring_spel"),
    ("@{7*7}",         "49",       "thymeleaf"),
    ("{{=7*7}}",       "49",       "liquid_pebble"),
    # Disambiguation probes
    ("{{7*'7'}}",      "7777777",  "jinja2"),    # Python string multiplication
    ("{{7*'7'}}",      "49",       "twig"),      # PHP numeric coercion
    # Error-based polyglot — triggers error in most engines
    ("${{<%[%'\"}}%\\.", "", "polyglot_error"),
]

# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclass
class SSTIFinding:
    url: str
    parameter: str
    payload: str
    engine: str           # jinja2 | twig | freemarker | erb | velocity | unknown
    expected_output: str
    actual_output: str    # snippet containing the rendered result
    severity: str = "critical"
    evidence: str = ""


# ---------------------------------------------------------------------------
# Payload loader
# ---------------------------------------------------------------------------

def _load_extra_probes(filename: str) -> list[str]:
    path = ASUR_ROOT / "payloads" / filename
    if path.exists():
        return [l.strip() for l in path.read_text().splitlines()
                if l.strip() and not l.startswith("#")]
    return []


# ---------------------------------------------------------------------------
# HTTP helpers
# ---------------------------------------------------------------------------

async def _submit(
    client: httpx.AsyncClient,
    form: Form,
    data: dict[str, str],
) -> str:
    try:
        if form.method.upper() == "POST":
            r = await client.post(form.action, data=data)
        else:
            r = await client.get(form.action, params=data)
        return r.text
    except Exception:
        return ""


def _build_data(form: Form, inject_field: str, payload: str) -> dict[str, str]:
    data: dict[str, str] = {}
    for f in form.fields:
        if f.field_type in ("submit", "button", "image", "reset"):
            continue
        if f.name == inject_field:
            data[f.name] = payload
        elif f.field_type == "hidden":
            data[f.name] = f.value
        else:
            data[f.name] = f.value or "asur_ssti"
    return data


def _refine_engine(confirmed_probes: list[str]) -> str:
    """Given a list of probe names that matched, return the most specific engine name."""
    if "jinja2" in confirmed_probes:
        return "jinja2"
    if "twig" in confirmed_probes:
        return "twig"
    if "freemarker_velocity_el" in confirmed_probes:
        return "freemarker/velocity"
    if "erb_jsp" in confirmed_probes:
        return "erb/jsp"
    if "spring_spel" in confirmed_probes:
        return "spring_spel"
    if "thymeleaf" in confirmed_probes:
        return "thymeleaf"
    if "smarty_twig" in confirmed_probes:
        return "smarty/twig"
    if "ruby_pebble" in confirmed_probes:
        return "ruby/pebble"
    if "jinja2_twig_pebble" in confirmed_probes:
        return "jinja2/twig/pebble"
    return "unknown"


# ---------------------------------------------------------------------------
# Main prober
# ---------------------------------------------------------------------------

async def probe_ssti(
    forms: list[Form],
    base_url: str,
    persister=None,
    scan_id: Optional[int] = None,
    payloads_dir: Optional[Path] = None,
    concurrency: int = 5,
) -> list[SSTIFinding]:
    """
    Test injectable form fields for Server-Side Template Injection.
    Returns list of confirmed SSTIFinding objects (CRITICAL severity).
    """
    findings: list[SSTIFinding] = []
    sem = asyncio.Semaphore(concurrency)

    async with httpx.AsyncClient(
        timeout=10,
        follow_redirects=True,
        verify=False,
        headers={"User-Agent": "Mozilla/5.0 (Asur Security Scanner)"},
    ) as client:

        for form in forms:
            fields = form.injectable_fields
            if not fields:
                continue

            log.info(f"SSTI probing {form.action} ({len(fields)} fields)")

            for field_obj in fields:
                fname = field_obj.name
                found = False

                async with sem:
                    # Step 1: Baseline — get clean response to compare against
                    baseline_data = _build_data(form, fname, "asur_baseline_7")
                    baseline_body = await _submit(client, form, baseline_data)

                    confirmed_probes: list[str] = []
                    best_finding: Optional[SSTIFinding] = None

                    # Step 2: Run each probe
                    for payload, expected, engine_hint in ENGINE_PROBES:
                        if found and engine_hint not in ("jinja2", "twig"):
                            # Once found, only run disambiguation probes
                            continue

                        data = _build_data(form, fname, payload)
                        body = await _submit(client, form, data)

                        if not expected:
                            # Polyglot error probe — look for error indicators
                            error_indicators = [
                                "template error", "syntax error", "unexpected token",
                                "jinja2.exceptions", "twig_error", "freemarker",
                                "template engine", "velocityexception",
                            ]
                            for indicator in error_indicators:
                                if indicator in body.lower() and indicator not in baseline_body.lower():
                                    confirmed_probes.append(engine_hint)
                                    idx = body.lower().find(indicator)
                                    snippet = body[max(0, idx-50): idx+200]
                                    if best_finding is None:
                                        best_finding = SSTIFinding(
                                            url=form.url,
                                            parameter=fname,
                                            payload=payload,
                                            engine="unknown (error-triggered)",
                                            expected_output="template error",
                                            actual_output=snippet,
                                            evidence=f"Template engine error triggered by polyglot probe",
                                        )
                                    break
                            continue

                        # Math expression probe: check rendered output NOT in baseline
                        if expected in body and expected not in baseline_body:
                            # Confirmed SSTI
                            idx = body.find(expected)
                            snippet = body[max(0, idx-80): idx+100]
                            confirmed_probes.append(engine_hint)

                            if best_finding is None:
                                best_finding = SSTIFinding(
                                    url=form.url,
                                    parameter=fname,
                                    payload=payload,
                                    engine=engine_hint,  # refined later
                                    expected_output=expected,
                                    actual_output=snippet,
                                    evidence=f"Expression '{payload}' rendered to '{expected}' — confirming template execution",
                                )
                            found = True

                    # Step 3: Refine engine from all matched probes
                    if best_finding:
                        best_finding.engine = _refine_engine(confirmed_probes)
                        findings.append(best_finding)
                        log.find(
                            f"[bold red][CRITICAL][/bold red] SSTI ({best_finding.engine}) "
                            f"on {form.action} field={fname}"
                        )
                        if persister and scan_id:
                            persister.add_finding(
                                scan_id=scan_id,
                                severity="critical",
                                category="Server-Side Template Injection",
                                title=f"SSTI — {best_finding.engine} [potential RCE]",
                                url=form.action,
                                parameter=fname,
                                evidence=best_finding.evidence,
                                detail=(
                                    f"Payload: {best_finding.payload}\n"
                                    f"Expected: {best_finding.expected_output}\n"
                                    f"Engine: {best_finding.engine}"
                                ),
                                module="ssti_prober",
                            )

    log.success(f"SSTI probe complete: {len(findings)} finding(s)")
    return findings


if __name__ == "__main__":
    import sys
    from asur.modules.crawler import crawl

    async def _main() -> None:
        url = sys.argv[1] if len(sys.argv) > 1 else "http://testphp.vulnweb.com"
        log.info(f"Crawling {url} ...")
        _, forms = await crawl(url, max_pages=10, max_depth=2)
        findings = await probe_ssti(forms, url)
        for f in findings:
            print(f"\n[CRITICAL] SSTI ({f.engine}) on {f.url} field={f.parameter}")
            print(f"  Payload: {f.payload}")
            print(f"  Evidence: {f.evidence[:200]}")

    asyncio.run(_main())
