"""
asur.modules.crawler
Web crawler and HTML form extractor.

Performs a BFS crawl from a start URL up to a configurable depth and page
count. For every page fetched it:
  - collects outbound links for further crawling
  - extracts all <form> blocks and their input fields

The extracted Form objects feed the injection modules (SQLi, XSS, SSTI)
with real attack surfaces.
"""
from __future__ import annotations

import asyncio
import re
import sys
from collections import deque
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse, urlunparse

import httpx

from asur.core import logger as log

# ---------------------------------------------------------------------------
# Extensions to skip — static assets that never contain forms
# ---------------------------------------------------------------------------
_SKIP_EXTENSIONS = frozenset(
    ".jpg .jpeg .png .gif .svg .ico .webp "
    ".css .js .woff .woff2 .ttf .eot "
    ".pdf .zip .tar .gz .rar .7z "
    ".mp3 .mp4 .avi .mov .wmv "
    ".xml .rss .atom".split()
)

# ---------------------------------------------------------------------------
# Regex helpers
# ---------------------------------------------------------------------------

# Captures the entire <form …> … </form> block (case-insensitive, dotall).
# Groups: 1 = opening tag + attributes, 2 = form body
_RE_FORM = re.compile(
    r"(<form\b[^>]*>)(.*?)</form>",
    re.IGNORECASE | re.DOTALL,
)

# Attribute extractors — match name="value" or name='value' or name=value
def _attr(tag: str, name: str) -> str:
    """Extract an attribute value from an HTML tag string."""
    pattern = re.compile(
        rf'\b{re.escape(name)}\s*=\s*(?:"([^"]*?)"|\'([^\']*?)\'|([^\s>]*))',
        re.IGNORECASE,
    )
    m = pattern.search(tag)
    if not m:
        return ""
    return m.group(1) or m.group(2) or m.group(3) or ""

def _attr_bool(tag: str, name: str) -> bool:
    """Return True if the boolean attribute (e.g. required) is present."""
    return bool(re.search(rf'\b{re.escape(name)}\b', tag, re.IGNORECASE))

# Matches <input …>, <textarea …>, <select …> (self-closing or not)
_RE_INPUT    = re.compile(r"<input\b[^>]*?>", re.IGNORECASE | re.DOTALL)
_RE_TEXTAREA = re.compile(r"<textarea\b[^>]*?>", re.IGNORECASE | re.DOTALL)
_RE_SELECT   = re.compile(r"<select\b[^>]*?>", re.IGNORECASE | re.DOTALL)

# Link extraction — <a href=…>, <link href=…>
# Captures the full href value including query strings; strips fragments.
_RE_LINKS = re.compile(
    r"""(?:<a\b[^>]*?\bhref\s*=\s*|<link\b[^>]*?\bhref\s*=\s*)"""
    r"""(?:"([^"#]*?)"|'([^'#]*?)'|([^\s>"'#]*))""",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass
class FormField:
    name: str
    field_type: str    # text | password | hidden | email | search | tel | textarea | select
    value: str = ""    # default/placeholder value
    required: bool = False


@dataclass
class Form:
    url: str           # page where form was found
    action: str        # form action URL (resolved to absolute)
    method: str        # GET | POST
    fields: list[FormField] = field(default_factory=list)
    enctype: str = "application/x-www-form-urlencoded"
    raw_html: str = ""  # the raw form HTML

    @property
    def injectable_fields(self) -> list[FormField]:
        """Fields that should be tested for injection.

        Excludes hidden values (CSRF tokens etc.), buttons, and file uploads.
        """
        return [
            f for f in self.fields
            if f.field_type not in ("hidden", "submit", "button", "image", "file", "reset")
        ]

    @property
    def is_login_candidate(self) -> bool:
        """True if the form looks like a login form."""
        types = {f.field_type for f in self.fields}
        names_lower = {f.name.lower() for f in self.fields}
        has_password = "password" in types
        has_username = bool(
            names_lower & {
                "username", "user", "email", "login", "uname",
                "userid", "user_id", "email_address",
            }
        )
        return has_password and (has_username or len(self.fields) <= 3)


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _normalise_url(url: str) -> str:
    """Strip fragment and trailing slash inconsistencies for dedup purposes."""
    parsed = urlparse(url)
    # Drop fragment; keep query string (different queries = different pages)
    normalised = urlunparse(parsed._replace(fragment=""))
    return normalised


def _same_domain(url: str, origin: str) -> bool:
    return urlparse(url).netloc == urlparse(origin).netloc


def _skip_url(url: str) -> bool:
    """True for non-HTML resources that are not worth crawling."""
    path = urlparse(url).path.lower()
    _, _, ext = path.rpartition(".")
    return f".{ext}" in _SKIP_EXTENSIONS if ext else False


def _extract_links(html: str, page_url: str) -> list[str]:
    """Return absolute URLs found in <a href=> and <link href=> tags."""
    links: list[str] = []
    for m in _RE_LINKS.finditer(html):
        raw = m.group(1) or m.group(2) or m.group(3) or ""
        raw = raw.strip()
        if not raw or raw.startswith(("javascript:", "mailto:", "tel:", "#")):
            continue
        abs_url = urljoin(page_url, raw)
        # Keep only http/https
        if urlparse(abs_url).scheme in ("http", "https"):
            links.append(_normalise_url(abs_url))
    return links


def _extract_forms(html: str, page_url: str) -> list[Form]:
    """Parse all <form> blocks in html and return Form objects."""
    forms: list[Form] = []

    for m in _RE_FORM.finditer(html):
        opening_tag = m.group(1)
        body         = m.group(2)
        raw_html     = m.group(0)

        raw_action = _attr(opening_tag, "action").strip()
        action = urljoin(page_url, raw_action) if raw_action else page_url
        method = (_attr(opening_tag, "method").strip().upper() or "GET")
        if method not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
            method = "GET"
        enctype = (
            _attr(opening_tag, "enctype").strip()
            or "application/x-www-form-urlencoded"
        )

        fields: list[FormField] = []

        # <input> elements
        for inp in _RE_INPUT.finditer(body):
            tag = inp.group(0)
            name = _attr(tag, "name")
            if not name:
                # inputs without a name are not submitted — skip
                continue
            ftype = (_attr(tag, "type").strip().lower() or "text")
            value = _attr(tag, "value")
            required = _attr_bool(tag, "required")
            fields.append(FormField(name=name, field_type=ftype, value=value, required=required))

        # <textarea> elements
        for ta in _RE_TEXTAREA.finditer(body):
            tag = ta.group(0)
            name = _attr(tag, "name")
            if not name:
                continue
            required = _attr_bool(tag, "required")
            fields.append(FormField(name=name, field_type="textarea", required=required))

        # <select> elements
        for sel in _RE_SELECT.finditer(body):
            tag = sel.group(0)
            name = _attr(tag, "name")
            if not name:
                continue
            required = _attr_bool(tag, "required")
            fields.append(FormField(name=name, field_type="select", required=required))

        forms.append(
            Form(
                url=page_url,
                action=action,
                method=method,
                fields=fields,
                enctype=enctype,
                raw_html=raw_html,
            )
        )

    return forms


# ---------------------------------------------------------------------------
# Core crawl function
# ---------------------------------------------------------------------------

async def crawl(
    start_url: str,
    max_pages: int = 50,
    max_depth: int = 3,
    same_domain_only: bool = True,
    timeout: int = 10,
    concurrency: int = 10,
) -> tuple[list[str], list[Form]]:
    """Crawl from start_url. Returns (all_urls_visited, all_forms_found).

    Performs a BFS traversal up to max_depth link hops, visiting at most
    max_pages pages. Forms are deduplicated by (action, method) fingerprint.
    """
    start_url = _normalise_url(start_url)
    visited: set[str] = set()
    all_forms: list[Form] = []
    seen_form_fingerprints: set[tuple[str, str]] = set()

    # BFS queue entries: (url, depth)
    queue: deque[tuple[str, int]] = deque()
    queue.append((start_url, 0))
    visited.add(start_url)

    sem = asyncio.Semaphore(concurrency)

    async def fetch(client: httpx.AsyncClient, url: str) -> str | None:
        async with sem:
            try:
                resp = await client.get(
                    url,
                    timeout=timeout,
                    follow_redirects=True,
                )
                ct = resp.headers.get("content-type", "")
                if "text/html" not in ct and "text/plain" not in ct:
                    return None
                return resp.text
            except (httpx.RequestError, httpx.HTTPStatusError) as exc:
                log.warn(f"fetch error [{url}]: {exc}")
                return None

    async with httpx.AsyncClient(
        headers={"User-Agent": "asur-crawler/1.0"},
        verify=False,          # many lab/CTF targets have self-signed certs
    ) as client:
        while queue and len(visited) <= max_pages:
            # Drain the current depth level in parallel, then process results
            current_level: list[tuple[str, int]] = []
            current_depth = queue[0][1] if queue else 0

            # Pull all items at the same depth level (or just fill a batch)
            batch: list[tuple[str, int]] = []
            while queue and len(batch) < concurrency:
                item = queue.popleft()
                batch.append(item)

            if not batch:
                break

            # Fetch the batch concurrently
            tasks = [
                asyncio.create_task(fetch(client, url))
                for url, _ in batch
            ]
            results = await asyncio.gather(*tasks, return_exceptions=True)

            for (url, depth), html in zip(batch, results):
                if isinstance(html, Exception) or html is None:
                    continue

                log.dim(f"  crawled [{depth}] {url}")

                # Extract and deduplicate forms
                page_forms = _extract_forms(html, url)
                new_forms = 0
                for form in page_forms:
                    fp = (form.action, form.method)
                    if fp not in seen_form_fingerprints:
                        seen_form_fingerprints.add(fp)
                        all_forms.append(form)
                        new_forms += 1

                if new_forms:
                    log.info(
                        f"Found {new_forms} form(s) on {url} "
                        f"({sum(len(f.injectable_fields) for f in page_forms)} injectable field(s))"
                    )

                # Queue outbound links if depth allows
                if depth < max_depth and len(visited) < max_pages:
                    for link in _extract_links(html, url):
                        if link in visited:
                            continue
                        if _skip_url(link):
                            continue
                        if same_domain_only and not _same_domain(link, start_url):
                            continue
                        visited.add(link)
                        queue.append((link, depth + 1))

    visited_list = list(visited)
    log.info(
        f"Crawl complete — {len(visited_list)} page(s) visited, "
        f"{len(all_forms)} unique form(s) found"
    )
    return visited_list, all_forms


# ---------------------------------------------------------------------------
# CLI entry point: python -m asur.modules.crawler <url>
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import json

    if len(sys.argv) < 2:
        print("Usage: python -m asur.modules.crawler <start_url> [max_pages] [max_depth]")
        sys.exit(1)

    start  = sys.argv[1]
    pages  = int(sys.argv[2]) if len(sys.argv) > 2 else 50
    depth  = int(sys.argv[3]) if len(sys.argv) > 3 else 3

    log.info(f"Starting crawl: {start}  max_pages={pages}  max_depth={depth}")

    urls_visited, forms_found = asyncio.run(
        crawl(start_url=start, max_pages=pages, max_depth=depth)
    )

    print(f"\n{'='*60}")
    print(f"URLs visited : {len(urls_visited)}")
    print(f"Forms found  : {len(forms_found)}")

    for i, form in enumerate(forms_found, 1):
        print(f"\n--- Form {i} ---")
        print(f"  Page   : {form.url}")
        print(f"  Action : {form.action}")
        print(f"  Method : {form.method}")
        print(f"  Fields : {len(form.fields)}")
        print(f"  Login? : {form.is_login_candidate}")
        for f in form.injectable_fields:
            print(f"    [{f.field_type}] {f.name!r}  (required={f.required})")
