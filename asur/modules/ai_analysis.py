"""
asur.modules.ai_analysis
LLM-powered narrative analysis of scan findings.

Supported backends (in order of preference for free/local use):
  - Ollama (local, free, default)       — llama3.2, mistral, qwen2.5
  - OpenAI (API key required)           — gpt-4o-mini
  - Anthropic (API key required)        — claude-3-haiku
  - AWS Bedrock (IAM required)          — amazon.nova-lite-v1:0

Falls back to rule-based scoring if no backend is available.
"""
from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Optional

import httpx

from asur.core import logger as log
from asur.core.persister import ScanPersister

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

class LLMBackend(str, Enum):
    OLLAMA    = "ollama"
    OPENAI    = "openai"
    ANTHROPIC = "anthropic"
    BEDROCK   = "bedrock"


SEVERITY_WEIGHTS = {"critical": 25, "high": 15, "medium": 5, "low": 2, "info": 0}

DEFAULT_MODELS = {
    LLMBackend.OLLAMA:    "llama3.2",
    LLMBackend.OPENAI:    "gpt-4o-mini",
    LLMBackend.ANTHROPIC: "claude-3-haiku-20240307",
    LLMBackend.BEDROCK:   "amazon.nova-lite-v1:0",
}

# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclass
class AnalysisResult:
    target: str
    scan_id: int
    model_used: str
    executive_summary: str
    critical_findings: list[str] = field(default_factory=list)
    attack_chains: list[str]     = field(default_factory=list)
    recommendations: list[str]   = field(default_factory=list)
    risk_score: int = 0
    risk_level: str = "low"
    full_analysis: str = ""
    timestamp: str = ""


# ---------------------------------------------------------------------------
# Prompt builder
# ---------------------------------------------------------------------------

def _build_prompt(
    target: str,
    findings: list[dict],
    subdomains: list[dict],
    paths: list[dict],
    tech_stack: str,
) -> str:
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        sev_counts[f.get("severity", "info")] = sev_counts.get(f.get("severity", "info"), 0) + 1

    findings_text = "\n".join(
        f"  [{f.get('severity','?').upper()}] {f.get('category','?')} | {f.get('title','?')} | "
        f"{f.get('url','?')} | {f.get('evidence','')[:100]}"
        for f in findings[:25]
    ) or "  (none)"

    live_subs = [s["subdomain"] for s in subdomains if s.get("is_live")][:10]
    top_paths = [p["url"] for p in paths[:10]]

    return f"""You are a senior penetration tester writing a professional security assessment report.

TARGET: {target}
TECHNOLOGIES DETECTED: {tech_stack or "unknown"}
LIVE SUBDOMAINS ({len(live_subs)}): {", ".join(live_subs) or "none found"}
PATHS OF INTEREST: {", ".join(top_paths) or "none"}

FINDING SUMMARY:
  Critical: {sev_counts["critical"]}
  High:     {sev_counts["high"]}
  Medium:   {sev_counts["medium"]}
  Low:      {sev_counts["low"]}
  Info:     {sev_counts["info"]}

FINDINGS (top {min(25, len(findings))}):
{findings_text}

Your task: Produce a JSON response with EXACTLY these keys:
{{
  "executive_summary": "2-3 sentence non-technical summary of the security posture",
  "critical_findings": ["detailed explanation of each critical/high finding and its real-world impact"],
  "attack_chains": ["describe how findings could be combined into multi-step attacks"],
  "recommendations": ["concrete, prioritized remediation steps — specific to the findings above"],
  "risk_score": <integer 0-100>,
  "risk_level": "<critical|high|medium|low>",
  "full_analysis": "<detailed markdown analysis>"
}}

Respond with ONLY the JSON object. No preamble, no markdown code fences."""


# ---------------------------------------------------------------------------
# Backend callers
# ---------------------------------------------------------------------------

async def _call_ollama(prompt: str, model: str, base_url: str) -> str:
    async with httpx.AsyncClient(timeout=120) as client:
        r = await client.post(
            f"{base_url}/api/generate",
            json={"model": model, "prompt": prompt, "stream": False},
        )
        r.raise_for_status()
        return r.json().get("response", "")


async def _call_openai(prompt: str, model: str, api_key: str) -> str:
    async with httpx.AsyncClient(timeout=60) as client:
        r = await client.post(
            "https://api.openai.com/v1/chat/completions",
            headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
            json={
                "model": model,
                "messages": [{"role": "user", "content": prompt}],
                "temperature": 0.3,
            },
        )
        r.raise_for_status()
        return r.json()["choices"][0]["message"]["content"]


async def _call_anthropic(prompt: str, model: str, api_key: str) -> str:
    async with httpx.AsyncClient(timeout=60) as client:
        r = await client.post(
            "https://api.anthropic.com/v1/messages",
            headers={
                "x-api-key": api_key,
                "anthropic-version": "2023-06-01",
                "Content-Type": "application/json",
            },
            json={
                "model": model,
                "max_tokens": 2048,
                "messages": [{"role": "user", "content": prompt}],
            },
        )
        r.raise_for_status()
        return r.json()["content"][0]["text"]


async def _call_bedrock(prompt: str, model: str) -> str:
    try:
        import boto3  # type: ignore
        import json as _json
    except ImportError:
        raise RuntimeError("boto3 not installed — run: pip install boto3")

    client = boto3.client("bedrock-runtime")
    body = _json.dumps({
        "messages": [{"role": "user", "content": [{"text": prompt}]}]
    })
    response = client.invoke_model(modelId=model, body=body)
    result = _json.loads(response["body"].read())
    return result["output"]["message"]["content"][0]["text"]


# ---------------------------------------------------------------------------
# Rule-based fallback
# ---------------------------------------------------------------------------

def _rule_based_analysis(target: str, scan_id: int, findings: list[dict]) -> AnalysisResult:
    """Generate a structured analysis without an LLM."""
    sev_counts: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        s = f.get("severity", "info")
        sev_counts[s] = sev_counts.get(s, 0) + 1

    score = min(100, sum(sev_counts[s] * w for s, w in SEVERITY_WEIGHTS.items()))
    level = (
        "critical" if score >= 75 else
        "high"     if score >= 50 else
        "medium"   if score >= 25 else
        "low"
    )

    summary = (
        f"The assessment of {target} identified {len(findings)} findings "
        f"({sev_counts['critical']} critical, {sev_counts['high']} high, "
        f"{sev_counts['medium']} medium). "
        f"Overall risk level is {level.upper()} (score: {score}/100)."
    )

    recs: list[str] = []
    categories = {f.get("category", "") for f in findings}
    if "SQL Injection" in categories:
        recs.append("Immediately patch SQL injection vulnerabilities — use parameterized queries or an ORM for all DB interactions.")
    if "Server-Side Template Injection" in categories:
        recs.append("SSTI vulnerabilities allow remote code execution. Restrict template input to trusted data only.")
    if "Cross-Site Scripting (XSS)" in categories:
        recs.append("Implement Content Security Policy (CSP) and encode all user-supplied output.")
    if any("JWT" in c for c in categories):
        recs.append("Fix JWT implementation: enforce algorithm (reject alg:none), use strong secrets (≥256-bit random), validate exp/iss claims.")
    if any("Exposure" in c or "Disclosure" in c for c in categories):
        recs.append("Remove exposed sensitive files (.env, .git, backup archives) from web root immediately.")
    if not recs:
        recs.append("Review all findings and apply vendor patches and security hardening per OWASP Top 10.")

    critical_details = [
        f"{f.get('title','')} on {f.get('url','')} — {f.get('evidence','')[:150]}"
        for f in findings if f.get("severity") in ("critical", "high")
    ]

    return AnalysisResult(
        target=target,
        scan_id=scan_id,
        model_used="rule-based (no LLM configured)",
        executive_summary=summary,
        critical_findings=critical_details,
        attack_chains=[],
        recommendations=recs,
        risk_score=score,
        risk_level=level,
        full_analysis=f"# Security Assessment: {target}\n\n{summary}\n\n"
                      + "## Recommendations\n" + "\n".join(f"- {r}" for r in recs),
        timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    )


# ---------------------------------------------------------------------------
# Response parser
# ---------------------------------------------------------------------------

def _parse_llm_response(text: str, target: str, scan_id: int, model: str) -> AnalysisResult:
    """Parse JSON from LLM response, with graceful fallback."""
    # Strip markdown code fences if present
    text = text.strip()
    if text.startswith("```"):
        text = text.split("```", 2)[1]
        if text.startswith("json"):
            text = text[4:]
        text = text.rsplit("```", 1)[0]

    try:
        data = json.loads(text.strip())
    except json.JSONDecodeError:
        # Try to find JSON object in the text
        import re
        match = re.search(r'\{.*\}', text, re.DOTALL)
        if match:
            try:
                data = json.loads(match.group())
            except Exception:
                data = {}
        else:
            data = {}

    return AnalysisResult(
        target=target,
        scan_id=scan_id,
        model_used=model,
        executive_summary=data.get("executive_summary", "Analysis unavailable."),
        critical_findings=data.get("critical_findings", []),
        attack_chains=data.get("attack_chains", []),
        recommendations=data.get("recommendations", []),
        risk_score=int(data.get("risk_score", 0)),
        risk_level=data.get("risk_level", "unknown"),
        full_analysis=data.get("full_analysis", text),
        timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    )


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

async def analyze_findings(
    target: str,
    scan_id: int,
    persister: ScanPersister,
    backend: LLMBackend = LLMBackend.OLLAMA,
    model: Optional[str] = None,
    ollama_url: str = "http://localhost:11434",
    openai_api_key: Optional[str] = None,
    anthropic_api_key: Optional[str] = None,
    max_findings: int = 20,
    output_dir: Optional[Path] = None,
) -> AnalysisResult:
    """
    Pull findings from persister, build a prompt, call the LLM,
    return a structured AnalysisResult.
    """
    findings  = persister.get_findings(scan_id)[:max_findings]
    subdomains = persister.get_subdomains(scan_id)
    paths     = persister.get_paths(scan_id)

    # Build tech stack string from subdomain technologies
    all_techs: set[str] = set()
    for s in subdomains:
        for t in (s.get("technologies") or []):
            all_techs.add(t)
    tech_stack = ", ".join(sorted(all_techs)) if all_techs else ""

    if not findings:
        log.warn("No findings to analyze — returning minimal result")
        return _rule_based_analysis(target, scan_id, [])

    prompt = _build_prompt(target, findings, subdomains, paths, tech_stack)
    effective_model = model or DEFAULT_MODELS[backend]
    result: Optional[AnalysisResult] = None

    log.info(f"Running AI analysis via {backend.value} ({effective_model}) ...")

    try:
        if backend == LLMBackend.OLLAMA:
            raw = await _call_ollama(prompt, effective_model, ollama_url)
        elif backend == LLMBackend.OPENAI:
            key = openai_api_key or os.environ.get("OPENAI_API_KEY", "")
            if not key:
                raise ValueError("OPENAI_API_KEY not set")
            raw = await _call_openai(prompt, effective_model, key)
        elif backend == LLMBackend.ANTHROPIC:
            key = anthropic_api_key or os.environ.get("ANTHROPIC_API_KEY", "")
            if not key:
                raise ValueError("ANTHROPIC_API_KEY not set")
            raw = await _call_anthropic(prompt, effective_model, key)
        elif backend == LLMBackend.BEDROCK:
            raw = await _call_bedrock(prompt, effective_model)
        else:
            raise ValueError(f"Unknown backend: {backend}")

        result = _parse_llm_response(raw, target, scan_id, effective_model)
        log.success(f"AI analysis complete — risk {result.risk_level.upper()} ({result.risk_score}/100)")

    except Exception as exc:
        log.warn(f"LLM call failed ({exc}), using rule-based analysis")
        result = _rule_based_analysis(target, scan_id, findings)

    # Save to disk
    if output_dir:
        out = output_dir / "ai_analysis.json"
        import dataclasses
        out.write_text(json.dumps(dataclasses.asdict(result), indent=2))
        log.info(f"Analysis saved to {out}")

    return result


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import sys
    import asyncio

    async def _main() -> None:
        if len(sys.argv) < 2:
            print("Usage: python -m asur.modules.ai_analysis <project_name> [--backend ollama|openai|anthropic|bedrock]")
            return

        project_name = sys.argv[1]
        backend_str = "ollama"
        for i, arg in enumerate(sys.argv):
            if arg == "--backend" and i + 1 < len(sys.argv):
                backend_str = sys.argv[i + 1]

        from asur.core.config import PROJECTS_BASE
        db_path = PROJECTS_BASE / project_name / "asur.db"
        if not db_path.exists():
            print(f"No database at {db_path}")
            return

        persister = ScanPersister(db_path)
        conn = persister._conn
        row = conn.execute("SELECT id, domain FROM scan_meta ORDER BY id DESC LIMIT 1").fetchone()
        if not row:
            print("No scans found.")
            return

        scan_id, domain = row
        backend = LLMBackend(backend_str)
        output_dir = PROJECTS_BASE / project_name / "report"
        output_dir.mkdir(exist_ok=True)

        result = await analyze_findings(
            target=domain,
            scan_id=scan_id,
            persister=persister,
            backend=backend,
            output_dir=output_dir,
        )

        from rich.console import Console
        from rich.panel import Panel
        c = Console()
        c.print(Panel(
            f"[bold]Risk Level:[/bold] {result.risk_level.upper()} ({result.risk_score}/100)\n\n"
            f"[bold]Summary:[/bold]\n{result.executive_summary}\n\n"
            f"[bold]Recommendations:[/bold]\n" + "\n".join(f"• {r}" for r in result.recommendations),
            title=f"AI Analysis — {domain}",
            border_style="red" if result.risk_level in ("critical","high") else "yellow",
        ))

    asyncio.run(_main())
