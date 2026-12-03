"""
asur.core.wildcard
Wildcard DNS detection, modeled on reconFTW's approach.

A wildcard domain resolves ANY subdomain, so brute-forcing it produces a
false positive for every word in the wordlist. Before brute-force we probe
each parent domain with random subdomains; if any of them resolve, the
domain is a wildcard and must be excluded from brute results.
"""
from __future__ import annotations

import asyncio
import secrets
import string
from urllib.parse import urlparse

import dns.resolver
import dns.exception

from asur.core.logger import info, warn, success

_TIMEOUT = 4.0  # seconds per DNS query


def _parents(domain: str) -> list[str]:
    """Return [domain] plus all its parent domains, closest first.

    For a.b.example.com -> ["a.b.example.com", "b.example.com", "example.com"]
    """
    parts = domain.strip().rstrip(".").split(".")
    # A registrable domain needs at least two labels (example.com).
    if len(parts) < 2:
        return [domain]
    return [".".join(parts[i:]) for i in range(len(parts) - 1)]


def _random_label(length: int = 12) -> str:
    """Random lowercase alphanumeric label, e.g. 'x7qk2mva1p0c'."""
    alphabet = string.ascii_lowercase + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))


def _resolve(name: str) -> bool:
    """Synchronously try to resolve `name`. True if it resolves to records."""
    try:
        dns.resolver.resolve(name, "A", lifetime=_TIMEOUT)
        return True
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer,
            dns.resolver.NoNameservers, dns.exception.Timeout):
        return False
    except Exception as exc:  # malformed name, network down, etc.
        warn(f"DNS lookup for {name} failed: {exc}")
        return False


async def _probe(domain: str, iterations: int) -> bool:
    """True if any random subdomain of `domain` resolves."""
    tasks = [
        asyncio.to_thread(_resolve, f"{_random_label()}.{domain}")
        for _ in range(iterations)
    ]
    results = await asyncio.gather(*tasks)
    return any(results)


async def detect_wildcards(domain: str, iterations: int = 3) -> set[str]:
    """
    Test multiple random subdomains against domain and all its parent domains.
    Returns set of domains that are wildcards (should be excluded from brute results).
    """
    domain = domain.strip().lower()
    # Strip scheme/path if a URL was passed in.
    if "://" in domain:
        domain = urlparse(domain).netloc or domain
    domain = domain.split(":")[0].strip().rstrip(".")

    candidates = _parents(domain)
    info(f"Checking {len(candidates)} domain(s) for wildcard DNS: "
         f"{', '.join(candidates)}")

    results = await asyncio.gather(*(_probe(c, iterations) for c in candidates))

    wildcards = {c for c, is_wild in zip(candidates, results) if is_wild}

    for c, is_wild in zip(candidates, results):
        if is_wild:
            warn(f"Wildcard DNS detected: {c} — brute-force results under it "
                 f"cannot be trusted")
        else:
            success(f"No wildcard: {c}")

    if not wildcards:
        info("No wildcard DNS found; safe to brute-force.")
    else:
        info(f"Wildcard domains to exclude: {', '.join(sorted(wildcards))}")

    return wildcards


def filter_wildcards(subdomains: list[str],
                     wildcard_domains: set[str]) -> list[str]:
    """Remove subdomains that belong to a wildcard domain."""
    wildcard_domains = {d.lower().rstrip(".") for d in wildcard_domains}
    kept: list[str] = []
    for sub in subdomains:
        labels = sub.strip().rstrip(".").lower().split(".")
        # A subdomain "belongs" to wildcard d if d is a label-suffix of it.
        excluded = any(
            labels[-len(w.split(".")):] == w.split(".")
            for w in wildcard_domains
        )
        if not excluded:
            kept.append(sub)
    return kept


if __name__ == "__main__":
    import sys

    async def _main() -> None:
        target = sys.argv[1] if len(sys.argv) > 1 else "example.com"
        wcards = await detect_wildcards(target)
        sample = ["a." + target, "b.c." + target]
        filtered = filter_wildcards(sample, wcards)
        info(f"Sample {sample} filtered to: {filtered}")

    asyncio.run(_main())
