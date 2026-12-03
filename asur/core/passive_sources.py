"""
asur.core.passive_sources
Async passive subdomain enumeration from free public sources (no API keys).

Sources:
  - crt.sh        (certificate transparency)
  - hackertarget  (host search API)
  - rapiddns      (subdomain search page)
  - certspotter   (certificate transparency, free tier)

Usage:
    python -m asur.core.passive_sources example.com
    from asur.core.passive_sources import gather_passive
"""
from __future__ import annotations

import asyncio
import json
import re
import sys
from typing import Any

import httpx

from asur.core import logger as _logger


class _Log:
    """Adapter exposing log.info/success/warn/error backed by asur.core.logger."""

    info = staticmethod(_logger.info)
    success = staticmethod(_logger.success)
    warn = staticmethod(_logger.warn)
    error = staticmethod(_logger.error)
    find = staticmethod(_logger.find)
    dim = staticmethod(_logger.dim)


log = _Log()

USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"

_TD_RE = re.compile(r"<td[^>]*>([^<]+)</td>", re.IGNORECASE)
_WILDCARD_RE = re.compile(r"^\*\.+")


def _clean_domain(entry: str, domain: str) -> str | None:
    """Normalize a candidate subdomain; return None if out of scope."""
    if not entry:
        return None
    host = entry.strip().strip(".").lower()
    host = _WILDCARD_RE.sub("", host)
    # certspotter / crt.sh may include wildcards or bare SANs
    if host.startswith("*."):
        host = host[2:]
    if not host:
        return None
    suffix = "." + domain.lower()
    if host != domain.lower() and not host.endswith(suffix):
        return None
    return host


async def _fetch(
    client: httpx.AsyncClient,
    url: str,
    source: str,
    timeout: float,
    retries: int = 1,
) -> Any:
    """GET a URL, return parsed body (json if possible, else text). Raises on error."""
    resp: httpx.Response | None = None
    last_exc: Exception | None = None
    for attempt in range(retries + 1):
        try:
            resp = await client.get(url, timeout=timeout, headers={"User-Agent": USER_AGENT})
            resp.raise_for_status()
            break
        except httpx.HTTPStatusError as exc:
            last_exc = exc
            if exc.response.status_code < 500 or attempt >= retries:
                raise
            log.warn(f"{source}: server error {exc.response.status_code}, retrying")
            await asyncio.sleep(2)
        except httpx.HTTPError as exc:
            last_exc = exc
            if attempt >= retries:
                raise
            await asyncio.sleep(2)
    if resp is None:
        raise last_exc or httpx.HTTPError("request failed")
    content_type = resp.headers.get("content-type", "")
    if "json" in content_type or "output=json" in url:
        try:
            return resp.json()
        except (json.JSONDecodeError, ValueError):
            pass
    return resp.text


async def query_crtsh(domain: str, client: httpx.AsyncClient, timeout: float = 15) -> list[str]:
    """Query crt.sh certificate transparency logs."""
    url = f"https://crt.sh/?q=%.{domain}&output=json"
    results: set[str] = set()
    data = await _fetch(client, url, "crtsh", timeout)
    if not isinstance(data, list):
        raise ValueError(f"crtsh: unexpected response type: {type(data).__name__}")
    for entry in data:
        # name_value may contain multiple newline-separated names
        for name in str(entry.get("name_value", "")).split("\n"):
            cleaned = _clean_domain(name, domain)
            if cleaned:
                results.add(cleaned)
    return sorted(results)


async def query_hackertarget(domain: str, client: httpx.AsyncClient, timeout: float = 15) -> list[str]:
    """Query hackertarget hostsearch API (free, unauthenticated)."""
    url = f"https://api.hackertarget.com/hostsearch/?q={domain}"
    results: set[str] = set()
    text = await _fetch(client, url, "hackertarget", timeout)
    if not isinstance(text, str):
        raise ValueError("hackertarget: unexpected non-text response")
    for line in text.splitlines():
        line = line.strip()
        if not line or "," not in line:
            continue
        host = line.split(",", 1)[0].strip()
        cleaned = _clean_domain(host, domain)
        if cleaned:
            results.add(cleaned)
    return sorted(results)


async def query_rapiddns(domain: str, client: httpx.AsyncClient, timeout: float = 15) -> list[str]:
    """Scrape RapidDNS subdomain table entries."""
    url = f"https://rapiddns.io/subdomain/{domain}?full=1"
    results: set[str] = set()
    text = await _fetch(client, url, "rapiddns", timeout)
    if not isinstance(text, str):
        raise ValueError("rapiddns: unexpected non-text response")
    for match in _TD_RE.finditer(text):
        raw = match.group(1).strip()
        # table also contains IPs, dates, types; only keep in-scope hosts
        cleaned = _clean_domain(raw, domain)
        if cleaned and raw.lower() != domain.lower():
            results.add(cleaned)
    return sorted(results)


async def query_certspotter(domain: str, client: httpx.AsyncClient, timeout: float = 15) -> list[str]:
    """Query certspotter issuances (free tier, no key required)."""
    url = (
        f"https://api.certspotter.com/v1/issuances"
        f"?domain={domain}&include_subdomains=true&expand=dns_names"
    )
    results: set[str] = set()
    data = await _fetch(client, url, "certspotter", timeout)
    if not isinstance(data, list):
        raise ValueError("certspotter: unexpected response type")
    for issuance in data:
        for name in issuance.get("dns_names", []) or []:
            cleaned = _clean_domain(name, domain)
            if cleaned:
                results.add(cleaned)
    return sorted(results)


async def _safe(source: str, coro) -> list[str]:
    """Run a source query; on failure log a warning and return empty list."""
    try:
        return await coro
    except Exception as exc:  # noqa: BLE001 - each source must fail independently
        log.warn(f"passive source '{source}' failed: {exc.__class__.__name__}: {exc}")
        return []


async def gather_passive(domain: str, timeout: int = 15) -> dict[str, list[str]]:
    """
    Query all passive sources concurrently.

    Returns a dict of per-source subdomain lists plus a sorted, deduplicated
    'merged' list across all sources.
    """
    domain = domain.strip().lower().strip(".")
    log.info(f"Starting passive enumeration for {domain} (timeout: {timeout}s)")

    async with httpx.AsyncClient(follow_redirects=True) as client:
        sources = {
            "crtsh": query_crtsh(domain, client, timeout),
            "hackertarget": query_hackertarget(domain, client, timeout),
            "rapiddns": query_rapiddns(domain, client, timeout),
            "certspotter": query_certspotter(domain, client, timeout),
        }
        outcomes = await asyncio.gather(
            *(_safe(name, coro) for name, coro in sources.items())
        )

    results: dict[str, list[str]] = {}
    merged: set[str] = set()
    for (name, _), found in zip(sources.items(), outcomes):
        results[name] = found
        merged.update(found)
        if found:
            log.success(f"{name}: {len(found)} subdomains")
        else:
            log.warn(f"{name}: no results")

    results["merged"] = sorted(merged)
    log.info(f"Passive enumeration complete: {len(merged)} unique subdomains (merged)")
    return results


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(f"Usage: python -m asur.core.passive_sources <domain>", file=sys.stderr)
        sys.exit(1)

    target_domain = sys.argv[1]

    async def _main() -> dict[str, list[str]]:
        return await gather_passive(target_domain, timeout=15)

    data = asyncio.run(_main())
    print()
    log.info("Results:")
    for source, hosts in data.items():
        log.find(f"{source}: {len(hosts)}")
        for host in hosts:
            print(f"    {host}")
