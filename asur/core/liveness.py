"""
asur.core.liveness
Async HTTP liveness prober inspired by httpx / httpx-toolkit.

Probes subdomains over HTTPS first (falling back to HTTP), enriches each
live host with IP, status, title, technology fingerprints, redirect
target, content length and response time.
"""
from __future__ import annotations

import asyncio
import re
import socket
import ssl
import time
from dataclasses import dataclass, field

import httpx

from asur.core.logger import info, success, warn

_TITLE_RE = re.compile(rb"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)

# Cookie-name (lowercased substring) -> technology mapping
_COOKIE_TECH = {
    "phpsessid": "PHP",
    "jsessionid": "Java/Tomcat",
    "asp.net": "ASP.NET",
    "asp.net_core": "ASP.NET Core",
    "cfid": "ColdFusion",
    "laravel_session": "Laravel",
    "csrftoken": "Django",
    "django": "Django",
    "rack.session": "Ruby on Rails",
    "express": "Express",
}

_REDIRECT_CODES = {301, 302, 303, 307, 308}


@dataclass
class LiveHost:
    subdomain: str
    url: str  # the URL that responded (https preferred)
    ip: str
    status_code: int
    title: str  # <title> tag content
    technologies: list[str] = field(default_factory=list)
    redirect_url: str = ""  # if 301/302, where it goes
    content_length: int = 0
    response_time_ms: float = 0.0


def _extract_title(body: bytes) -> str:
    match = _TITLE_RE.search(body)
    if not match:
        return ""
    title = match.group(1).decode("utf-8", errors="replace")
    return re.sub(r"\s+", " ", title).strip()


def _fingerprint(headers: httpx.Headers) -> list[str]:
    techs: list[str] = []
    seen: set[str] = set()

    def add(tech: str) -> None:
        if tech and tech not in seen:
            seen.add(tech)
            techs.append(tech)

    server = headers.get("server")
    if server:
        add(f"Server: {server}")

    xpb = headers.get("x-powered-by")
    if xpb:
        add(f"X-Powered-By: {xpb}")

    gen = headers.get("x-generator")
    if gen:
        add(f"Generator: {gen}")

    if headers.get("x-drupal-cache"):
        add("Drupal")
    if headers.get("x-joomla-token"):
        add("Joomla")

    # Set-Cookie names -> technology
    for cookie_header in headers.get_list("set-cookie"):
        name = cookie_header.split("=", 1)[0].strip()
        if not name:
            continue
        lowered = name.lower()
        for prefix, tech in _COOKIE_TECH.items():
            if prefix in lowered:
                add(tech)

    # CDN / cache layers
    if headers.get("via"):
        add("Via (proxy/CDN)")
    if headers.get("x-varnish"):
        add("Varnish cache")
    if headers.get("cf-ray"):
        add("Cloudflare")
    if headers.get("x-served-by") and "cache" in headers.get("x-served-by", "").lower():
        add("Fastly CDN")

    return techs


async def _resolve_ip(host: str) -> str:
    try:
        return await asyncio.to_thread(socket.gethostbyname, host)
    except (socket.gaierror, OSError):
        return ""


async def _probe_scheme(
    client: httpx.AsyncClient, subdomain: str, scheme: str
) -> tuple[httpx.Response, float] | None:
    """GET the URL; return (response, elapsed_ms) or None on failure."""
    url = f"{scheme}://{subdomain}"
    start = time.perf_counter()
    try:
        response = await client.get(url)
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return response, elapsed_ms
    except (
        httpx.TimeoutException,
        httpx.ConnectError,
        httpx.ConnectTimeout,
        httpx.ReadError,
        httpx.WriteError,
        httpx.PoolTimeout,
        ssl.SSLError,
    ):
        return None
    except httpx.HTTPError:
        return None
    except Exception:
        # Defensive catch-all: one bad host must never crash the run.
        return None


async def _probe_host(
    subdomain: str,
    client: httpx.AsyncClient,
    semaphore: asyncio.Semaphore,
    prefer_https: bool,
) -> LiveHost | None:
    async with semaphore:
        schemes = ("https", "http") if prefer_https else ("http", "https")
        for scheme in schemes:
            probed = await _probe_scheme(client, subdomain, scheme)
            if probed is None:
                continue
            response, elapsed_ms = probed

            redirect_url = ""
            if response.status_code in _REDIRECT_CODES:
                redirect_url = str(response.headers.get("location", ""))

            body = b""
            try:
                body = await response.aread()
            except Exception:
                body = b""

            ip = await _resolve_ip(subdomain)

            content_length = len(body)
            if not content_length:
                try:
                    content_length = int(
                        response.headers.get("content-length", 0) or 0
                    )
                except ValueError:
                    content_length = 0

            return LiveHost(
                subdomain=subdomain,
                url=str(response.request.url),
                ip=ip,
                status_code=response.status_code,
                title=_extract_title(body),
                technologies=_fingerprint(response.headers),
                redirect_url=redirect_url,
                content_length=content_length,
                response_time_ms=round(elapsed_ms, 2),
            )
        return None


async def probe_liveness(
    subdomains: list[str],
    concurrency: int = 50,
    timeout: int = 5,
    prefer_https: bool = True,
) -> list[LiveHost]:
    """Probe each subdomain over HTTPS first, fall back to HTTP.
    Returns only hosts that responded."""
    if not subdomains:
        return []

    semaphore = asyncio.Semaphore(concurrency)
    timeout_cfg = httpx.Timeout(timeout, connect=timeout)

    async with httpx.AsyncClient(
        timeout=timeout_cfg,
        verify=False,  # research tooling: probe self-signed/invalid hosts too
        follow_redirects=False,  # capture actual status + Location header
        headers={
            "User-Agent": "Mozilla/5.0 (compatible; Asur/0.1; +security-research)"
        },
    ) as client:
        tasks = [
            _probe_host(sub, client, semaphore, prefer_https)
            for sub in subdomains
        ]
        results = await asyncio.gather(*tasks)

    live = [r for r in results if r is not None]
    live.sort(key=lambda h: h.subdomain)

    info(f"Liveness: {len(live)}/{len(subdomains)} hosts responded")
    for host in live:
        success(f"  {host.url} [{host.status_code}] {host.title!r}")
    if len(live) < len(subdomains):
        warn(f"Liveness: {len(subdomains) - len(live)} host(s) did not respond")

    return live


if __name__ == "__main__":
    from asur.core.logger import dim

    TEST_HOSTS = [
        "example.com",
        "httpbin.org",
        "nonexistent-host-abcxyz-12345.example.invalid",
    ]

    dim("Running liveness probe test block...")


    async def _main() -> None:
        results = await probe_liveness(TEST_HOSTS, concurrency=10, timeout=5)
        for r in results:
            print(
                f"{r.subdomain:45s} {r.status_code} "
                f"{r.response_time_ms:8.2f}ms ip={r.ip or 'n/a'} "
                f"tech={r.technologies} "
                f"title={r.title!r} redirect={r.redirect_url!r} "
                f"len={r.content_length}"
            )


    asyncio.run(_main())
