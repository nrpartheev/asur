"""
asur.modules.fingerprinter
Wappalyzer-style technology fingerprinter.

Fetches a URL and identifies the underlying tech stack from:
  1. HTTP response headers (Server, X-Powered-By, ...)
  2. Cookie names (PHPSESSID, JSESSIONID, laravel_session, ...)
  3. HTML meta tags (generator, ...)
  4. Script src URLs and inline JS patterns
  5. HTML body patterns (generator meta, powered-by comments, error pages)

All matching is regex-based (no bs4). The signature database is hardcoded
in this module. Findings that imply a vulnerability (e.g. an outdated
PHP version) are persisted via asur.core.persister.add_finding.

Standalone usage:
    python -m asur.modules.fingerprinter https://example.com [--db out.db]
"""
from __future__ import annotations

import asyncio
import re
import sys
from dataclasses import dataclass
from typing import Optional

import httpx

# ---------------------------------------------------------------------------
# Logging (falls back to plain print when asur is not importable)
# ---------------------------------------------------------------------------
try:
    from asur.core.logger import info, warn, error, find as _find
except ImportError:  # pragma: no cover - standalone fallback
    def info(msg: str) -> None:  print(f"[*] {msg}")
    def warn(msg: str) -> None:  print(f"[!] {msg}")
    def error(msg: str) -> None: print(f"[x] {msg}")
    def _find(msg: str) -> None: print(f"[->] {msg}")


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------
@dataclass
class Technology:
    name: str
    category: str        # web_server | language | framework | cdn_waf | database | js_library
    version: str = ""
    confidence: int = 0   # 0-100
    evidence: str = ""   # what triggered the detection


# Convenience container used internally while merging evidence.
class _Accumulator(dict):
    """name -> Technology, merging evidence and bumping confidence."""

    def add(self, name: str, category: str, version: str, confidence: int,
            evidence: str) -> None:
        tech = self.get(name)
        if tech is None:
            self[name] = Technology(name, category, version or "",
                                    min(confidence, 100), evidence)
            return
        # Merge: keep best version, cap confidence at 100, join evidence.
        if version and (not tech.version or len(version) > len(tech.version)):
            tech.version = version
        tech.confidence = min(tech.confidence + 10, 100) if confidence >= 50 else tech.confidence
        tech.evidence = f"{tech.evidence}; {evidence}"

    def add_all(self, techs: list[Technology]) -> None:
        for t in techs:
            self.add(t.name, t.category, t.version, t.confidence, t.evidence)


# ---------------------------------------------------------------------------
# Signature database
# ---------------------------------------------------------------------------

# --- web servers -----------------------------------------------------------
# Header value substring -> (name, version regex). Version captured from the
# same header value (group 1), e.g. "Apache/2.4.51 (Unix)".
_WEB_SERVER_SIGS: dict[str, tuple[str, str]] = {
    "apache":   ("Apache",   r"Apache(?:/[A-Za-z]+)?/([\d.]+)"),
    "nginx":    ("Nginx",    r"nginx/([\d.]+)"),
    "iis":      ("IIS",      r"Microsoft-IIS/([\d.]+)"),
    "microsoft-iis": ("IIS", r"Microsoft-IIS/([\d.]+)"),
    "litespeed": ("LiteSpeed", r"LiteSpeed(?:/([\d.]+))?"),
    "openlitespeed": ("LiteSpeed", r"openlitespeed/([\d.]+)"),
    "caddy":    ("Caddy",    r"(?:caddy|Caddy)/?([\d.]+)?"),
    "gunicorn": ("Gunicorn", r"gunicorn/?([\d.]+)?"),
    "jetty":    ("Jetty",    r"[Jj]etty(?:\([\w.]+\))?/?([\d.]+(?:\.\d+)*)?"),
    "tomcat":   ("Tomcat",   r"[Cc]oyote-Tomcat|Tomcat/?([\d.]*)?"),
    "cowboy":   ("Cowboy",   r"cowboy/?([\d.]+)?"),
    "uvicorn":  ("Uvicorn",  r"uvicorn/?([\d.]+)?"),
    "tornado":  ("Tornado",  r"TornadoServer/([\d.]+)"),
}

# --- languages --------------------------------------------------------------
# X-Powered-By substring -> (name, version regex)
_LANGUAGE_HEADER_SIGS: dict[str, tuple[str, str]] = {
    "php":          ("PHP",     r"PHP/?([\d.]+(?:\.[\w-]+)?)?"),
    "asp.net":      ("ASP.NET", r"ASP\.NET/?([\d.]+(?:\.\d+)*)?"),
    "express":      ("Node.js", r"Express"),
    "servlet":      ("Java",    r"Servlet"),
    "jsessionid":   ("Java",    r""),
    "ruby":         ("Ruby",    r"Ruby/?([\d.]+)?"),
    "node":         ("Node.js", r""),
}

# Cookie name -> (technology name, category, confidence)
_COOKIE_SIGS: dict[str, tuple[str, str, int]] = {
    "phpsessid":       ("PHP", "language", 85),
    "jsessionid":      ("Java", "language", 80),
    "laravel_session": ("Laravel", "framework", 85),
    "laravel_token":   ("Laravel", "framework", 80),
    "_session_id":     ("Rails", "framework", 75),
    "django_sessionid": ("Django", "framework", 80),
    "csrftoken":       ("Django", "framework", 60),
    "aspsessionid":    ("ASP.NET", "language", 75),
    "asp.net":         ("ASP.NET", "language", 75),
    "cloudflare":      ("Cloudflare", "cdn_waf", 70),
    "__cfduid":        ("Cloudflare", "cdn_waf", 85),
    "__cfruid":        ("Cloudflare", "cdn_waf", 90),
    "joomla_user_state": ("Joomla", "framework", 85),
    "x-mapping":       ("IIS", "web_server", 55),
    "xslt_session":    ("IIS", "web_server", 55),
    "xsrf-token":      ("Express", "framework", 45),
    "connect.sid":     ("Express", "framework", 70),
    "rack.session":    ("Rails", "framework", 85),
    "ci_session":      ("CodeIgniter", "framework", 70),
    "symfony":         ("Symfony", "framework", 75),
    "wordpress_":      ("WordPress", "framework", 90),
    "wp-settings-":    ("WordPress", "framework", 90),
    "woocommerce_items": ("WooCommerce", "framework", 80),
}

# Meta generator tag value substring -> (name, confidence)
_META_GENERATOR_SIGS: list[tuple[str, str, int, str]] = [
    # (needle, tech, confidence, version regex)
    ("wordpress",    "WordPress", 90, r"WordPress\s+([\d.]+)"),
    ("drupal",       "Drupal", 90, r"Drupal\s+([\d.]+)"),
    ("joomla",       "Joomla", 90, r"Joomla!\s*-?\s*(?:Open Source - )?v?([\d.]+)?"),
    ("magento",      "Magento", 90, r"Magento?\s*([\d.]+)?"),
    ("django",       "Django", 80, r""),
    ("rails",        "Rails", 75, r""),
    ("wix.com",      "Wix", 95, r""),
    ("shopify",      "Shopify", 95, r""),
    ("gator",        "Hostinger", 70, r""),
    ("sitefinity",   "Sitefinity", 90, r"([\d.]+)"),
    (" TYPO3",       "TYPO3", 90, r"TYPO3? ?(?:CMS )?([\d.]+)?"),
    ("ghost",        "Ghost", 90, r"Ghost\s+([\d.]+)?"),
]

# Frameworks detected via dedicated header signatures:
# (header key, needle, tech, confidence, version regex)
_HEADER_SIGS: list[tuple[str, str, str, int, str]] = [
    ("x-pingback",     "",           "WordPress", 90, r""),
    ("x-drupal-cache", "",           "Drupal",    85, r""),
    ("x-generator",    "drupal",     "Drupal",    90, r"Drupal\s*([\d.]+)?"),
    ("x-generator",    "backdrop",   "Backdrop CMS", 90, r""),
    ("x-runtime",      "",           "Rails",     80, r""),
    ("x-application-context", "",    "Spring",    85, r""),
    ("x-rack-cache",   "",           "Rails",     75, r""),
    ("x-varnish",      "",           "Varnish",   85, r""),
    ("cf-ray",         "",           "Cloudflare", 95, r""),
    ("cf-cache-status", "",          "Cloudflare", 95, r""),
    ("server",         "cloudflare", "Cloudflare", 95, r""),
    ("x-amz-cf-id",    "",           "AWS CloudFront", 95, r""),
    ("x-amz-cf-pop",   "",           "AWS CloudFront", 95, r""),
    ("via",            "cloudfront", "AWS CloudFront", 90, r""),
    ("fastly-stats",   "",           "Fastly",    95, r""),
    ("x-served-by",    "cache-",     "Fastly",    70, r""),
    ("x-served-by",    "varnish",    "Varnish",   70, r""),
    ("x-akamai-transformed", "",    "Akamai",    95, r""),
    ("server",         "akamaighost", "Akamai",    95, r""),
    ("x-sucuri-id",    "",           "Sucuri",    95, r""),
    ("server",         "sucuri",     "Sucuri",    95, r""),
    ("server",         "imperva",    "Imperva",   95, r""),
    ("x-iinfo",        "",           "Imperva",   90, r""),
    ("x-cdn",          "impress",    "Imperva",   90, r""),
    ("server",         "mod_security", "ModSecurity", 80, r""),
    ("x-mod-security", "",           "ModSecurity", 90, r""),
    ("server",         "ddos-guard", "DDoS-Guard", 90, r""),
    ("x-vercel-id",    "",           "Vercel",    95, r""),
    ("x-github-request-id", "",      "GitHub Pages", 95, r""),
    ("x-shopify-stage", "",          "Shopify",   95, r""),
    ("server",         "netlify",    "Netlify",   95, r""),
    ("x-nextjs-cache", "",          "Next.js",   85, r""),
    ("x-powered-by",   "next.js",    "Next.js",   90, r"Next\.js\s*([\d.]+)?"),
    ("x-powered-by",   "sails",      "Sails.js",  90, r"sails/?([\d.]+)?"),
    ("x-powered-by",   "express",    "Express",   85, r"Express/?([\d.]+)?"),
    ("x-powered-by",   "php",        "PHP",       95, r"PHP/?([\d.]+(?:\.[\w-]+)?)?"),
    ("x-powered-by",   "asp.net",    "ASP.NET",   95, r"ASP\.NET/?([\d.]+)?"),
    ("x-powered-by",   "asp.net mvc", "ASP.NET MVC", 85, r""),
    ("x-powered-by",   "zend",       "Zend",      80, r""),
    ("x-powered-by",   "jsf",        "JavaServer Faces", 85, r""),
    ("x-ua-compatible", "ie=edge",   "ASP.NET",   30, r""),  # weak signal
    ("x-aspnet-version", "",         "ASP.NET",   95, r"([\d.]+)"),
    ("x-aspnetmvc-version", "",      "ASP.NET MVC", 95, r"([\d.]+)"),
]

# Body regexes: (pattern, tech, category, confidence, version group index)
_BODY_SIGS: list[tuple[str, str, str, int, int]] = [
    (r"/wp-content/",                          "WordPress", "framework", 90, 0),
    (r"/wp-includes/",                          "WordPress", "framework", 90, 0),
    (r"wp-json/?\"|/wp-json/",                  "WordPress", "framework", 85, 0),
    (r"csrfmiddlewaretoken",                    "Django",    "framework", 90, 0),
    (r"__django",                               "Django",    "framework", 75, 0),
    (r"/static/admin/(?:css|js)/",              "Django",    "framework", 60, 0),
    (r"/sites/default/(?:files|themes|modules)", "Drupal",   "framework", 90, 0),
    (r"/core/assets/",                          "Drupal",    "framework", 55, 0),
    (r"/media/jui/css/",                        "Joomla",    "framework", 90, 0),
    (r"/components/com_",                       "Joomla",    "framework", 80, 0),
    (r"/modules/mod_",                          "Joomla",    "framework", 75, 0),
    (r"Magento",                                "Magento",   "framework", 70, 0),
    (r"/skin/frontend/",                        "Magento",   "framework", 90, 0),
    (r"/js/mage/",                              "Magento",   "framework", 80, 0),
    (r"Laravel.{0,20}framework",                 "Laravel",   "framework", 70, 0),
    (r"symfony",                                "Symfony",   "framework", 55, 0),
    (r"webpack://",                             "Webpack",   "js_library", 70, 0),
    (r"__NEXT_DATA__",                          "Next.js",   "framework", 95, 0),
    (r"_nuxt/",                                 "Nuxt.js",   "framework", 90, 0),
    (r"react(?:\.development)?\.min\.js|_react", "React",   "js_library", 80, 0),
    (r"angular(?:\.min)?\.js|ng-app",           "Angular",  "js_library", 80, 0),
    (r"vue(?:\.runtime)?(?:\.min)?\.js|v-cloak", "Vue.js",   "js_library", 80, 0),
    (r"jquery(?:[-.]v)?(?:\.min)?\.js",         "jQuery",    "js_library", 80, 0),
    (r"bootstrap(?:\.min)?\.js",                "Bootstrap", "js_library", 75, 0),
]

# Script src / inline JS pattern database.
# (pattern, tech, category, confidence, version regex)
_SCRIPT_SIGS: list[tuple[str, str, str, int, str]] = [
    (r"wp-includes|wp-content",              "WordPress", "framework", 90, r""),
    (r"/static/admin/",                      "Django",    "framework", 60, r""),
    (r"/sites/default/",                     "Drupal",    "framework", 80, r""),
    (r"jquery[.-]?([\d.]+)?(?:\.min)?\.js",   "jQuery",    "js_library", 85, r"(\d+(?:\.\d+)+)"),
    (r"react(?:-dom)?(?:\.production)?(?:\.min)?\.js", "React", "js_library", 80, r""),
    (r"angular(?:\.min)?\.js",               "Angular",   "js_library", 80, r""),
    (r"vue(?:\.min)?\.js",                   "Vue.js",    "js_library", 80, r""),
    (r"bootstrap(?:\.min)?\.(?:js|css)",     "Bootstrap", "js_library", 75, r""),
    (r"modernizr",                            "Modernizr", "js_library", 70, r""),
    (r"ga(?:\.js|\()?['\"]UA-",              "Google Analytics", "js_library", 70, r""),
    (r"gtag/js",                              "Google Analytics", "js_library", 70, r""),
    (r"googletagmanager.com/gtm.js",          "Google Tag Manager", "js_library", 90, r""),
    (r"core-js",                              "core-js",   "js_library", 60, r""),
    (r"polyfill.io",                          "Polyfill.io", "js_library", 60, r""),
]

# Database error message / comment patterns.
# (pattern, tech, confidence)
_DB_SIGS: list[tuple[str, str, int]] = [
    (r"(?:mysql|MySQL)[^<\n]{0,120}(?:syntax|query|error)", "MySQL", 85),
    (r"You have an error in your SQL syntax|syntax to use near", "MySQL", 90),
    (r"mysql_connect|mysqli?_[a-z_]+\(",      "MySQL", 70),
    (r"PostgreSQL.{0,120}ERROR|PG::\w+Error|psql:", "PostgreSQL", 85),
    (r"SQLSTATE\[[\dA-Z]+\]",                 "PostgreSQL", 60),
    (r"Microsoft (?:SQL Server|OLE DB|ODBC)",  "MSSQL", 85),
    (r"\bUnclosed quotation mark after the character string", "MSSQL", 80),
    (r"MongoError|MongoDB|bson",              "MongoDB", 80),
    (r"redis\.errors|WRONGTYPE Operation|Redis [Cc]ommand", "Redis", 80),
    (r"ORA-\d{5}",                            "Oracle", 90),
    (r"SQLite/JDBCDriver|SQLITE_ERROR|sqlite3", "SQLite", 75),
    (r"MariaDB",                              "MariaDB", 85),
]

# ---------------------------------------------------------------------------
# Version knowledge — "outdated" cutoffs for vuln finding persistence.
# A detected version strictly below cutoff (major.minor compare) is flagged.
# ---------------------------------------------------------------------------
_EOL_CUTOFFS: dict[str, tuple[str, str]] = {
    # name: (cutoff, e.g. current supported minimum)
    "PHP":       ("8.1", "PHP < 8.1 is end-of-life and no longer receiving security fixes"),
    "Apache":    ("2.4.58", "Apache httpd < 2.4.58 has known security fixes; upgrade to the latest 2.4.x"),
    "Nginx":     ("1.25", "Nginx < 1.25 is outdated; upgrade to the current stable release"),
    "WordPress": ("6.4", "WordPress < 6.4 is outdated and missing security fixes"),
    "jQuery":    ("3.5", "jQuery < 3.5 contains XSS (CVE-2020-11022/CVE-2020-11023)"),
    "IIS":       ("10", "IIS < 10 is outdated and unsupported"),
    "Joomla":    ("4", "Joomla < 4 is end-of-life"),
    "Drupal":    ("9", "Drupal < 9 is end-of-life"),
}

_USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36"

# ---------------------------------------------------------------------------
# Regex helpers
# ---------------------------------------------------------------------------
_RE_META_GENERATOR = re.compile(
    r"<meta[^>]+name=[\"']generator[\"'][^>]*>", re.IGNORECASE
)
_RE_META_CONTENT = re.compile(
    r"content=[\"']([^\"']*)[\"']", re.IGNORECASE
)
_RE_SCRIPTS = re.compile(
    r"<script[^>]*\bsrc=[\"']([^\"']+)[\"']", re.IGNORECASE
)
_RE_COOKIE_NAME = re.compile(r"([A-Za-z0-9_\-.]+)\s*=", re.IGNORECASE)
_RE_VERSION = re.compile(r"([\d]+(?:\.[\d]+)+)")


def _vtuple(v: str) -> tuple[int, ...]:
    """'2.4.51' -> (2, 4, 51); '2' -> (2,)."""
    try:
        return tuple(int(p) for p in v.split(".") if p)
    except ValueError:
        return ()


def _is_outdated(name: str, version: str) -> Optional[str]:
    """Return an advisory note if version is below the EOL cutoff."""
    entry = _EOL_CUTOFFS.get(name)
    if not entry or not version:
        return None
    cutoff, note = entry
    got, cut = _vtuple(version), _vtuple(cutoff)
    if not got or not cut:
        return None
    # Compare up to shared depth.
    depth = min(len(got), len(cut))
    if got[:depth] < cut[:depth]:
        return f"{name} {version} detected (< {cutoff}). {note}."
    return None


# ---------------------------------------------------------------------------
# Analysis pipeline
# ---------------------------------------------------------------------------
def _analyze_server_headers(headers: dict[str, str], acc: _Accumulator) -> None:
    server = headers.get("server", "")
    powered = headers.get("x-powered-by", "")

    for value, source in ((server, "Server"), (powered, "X-Powered-By")):
        if not value:
            continue
        low = value.lower()
        # Coyote must win over the generic "apache" needle.
        if "coyote" in low:
            acc.add("Tomcat", "web_server", "", 85, f"{source}: {value}")
            continue
        for needle, (name, vpat) in _WEB_SERVER_SIGS.items():
            if needle in low:
                ver = ""
                m = re.search(vpat, value, re.IGNORECASE)
                if m:
                    ver = m.group(1) or ""
                acc.add(name, "web_server", ver, 90, f"{source}: {value}")
                break  # one web server per header

    # generic header signatures
    for key, needle, name, conf, vpat in _HEADER_SIGS:
        value = headers.get(key, "")
        if not value or (needle and needle not in value.lower()):
            continue
        ver = ""
        if vpat:
            m = re.search(vpat, value, re.IGNORECASE)
            if m:
                ver = m.group(1) or ""
        category = "cdn_waf" if name in (
            "Cloudflare", "Fastly", "AWS CloudFront", "Akamai", "Sucuri",
            "Imperva", "ModSecurity", "DDoS-Guard", "Varnish",
        ) else ("language" if name in ("PHP", "ASP.NET", "ASP.NET MVC") else "framework")
        acc.add(name, category, ver, conf, f"{key}: {value}")


def _analyze_cookies(cookie_names: list[str], acc: _Accumulator) -> None:
    for cname in cookie_names:
        key = cname.lower()
        if key.startswith("wordpress_") or key.startswith("wp-settings-"):
            sig = ("WordPress", "framework", 85)
        elif key.startswith("x-mapping"):
            sig = ("IIS", "web_server", 55)
        elif key.endswith("_session"):
            sig = ("Rails", "framework", 65)
        else:
            sig = _COOKIE_SIGS.get(key)
        if sig is None:
            continue
        name, category, conf = sig
        acc.add(name, category, "", conf, f"cookie: {cname}")


def _analyze_meta(html: str, acc: _Accumulator) -> None:
    for m in _RE_META_GENERATOR.finditer(html):
        tag = m.group(0)
        cm = _RE_META_CONTENT.search(tag)
        if not cm:
            continue
        content = cm.group(1)
        low = content.lower()
        for needle, name, conf, vpat in _META_GENERATOR_SIGS:
            if needle.lower() in low:
                ver = ""
                if vpat:
                    vm = re.search(vpat, content, re.IGNORECASE)
                    if vm and vm.groups():
                        ver = vm.group(1) or ""
                acc.add(name, "framework", ver, conf,
                        f"<meta generator> {content!r}")
                break


def _analyze_scripts(html: str, acc: _Accumulator) -> None:
    srcs = [m.group(1) for m in _RE_SCRIPTS.finditer(html)]
    for src in srcs:
        for pattern, name, category, conf, vpat in _SCRIPT_SIGS:
            if re.search(pattern, src, re.IGNORECASE):
                ver = ""
                if vpat:
                    vm = re.search(vpat, src)
                    if vm and vm.groups():
                        ver = vm.group(1) or ""
                acc.add(name, category, ver, conf, f"script src: {src}")
                break
    # inline JS / body patterns
    for pattern, name, category, conf, _vi in _BODY_SIGS:
        if re.search(pattern, html, re.IGNORECASE):
            acc.add(name, category, "", conf, f"body pattern: {pattern}")


def _analyze_body_errors(html: str, acc: _Accumulator) -> None:
    # PHP error pages
    if re.search(r"PHP (?:Notice|Warning|Fatal error|Deprecated)", html):
        acc.add("PHP", "language", "", 75, "PHP error message in body")
    # powered-by style comments
    for cm in re.finditer(r"<!--(.{0,200}?)-->", html, re.DOTALL):
        text = cm.group(1)
        low = text.lower()
        if "powered by" in low or "generated by" in low:
            for needle, name, conf, vpat in _META_GENERATOR_SIGS:
                if needle.lower() in low:
                    acc.add(name, "framework", "", conf,
                            f"comment: {text.strip()[:80]!r}")
                    break
            if "php" in low:
                acc.add("PHP", "language", "", 60, f"comment: {text.strip()[:80]!r}")
    # database fingerprints
    for pattern, name, conf in _DB_SIGS:
        if re.search(pattern, html, re.IGNORECASE):
            acc.add(name, "database", "", conf, f"error pattern: {pattern}")


def analyze_response(headers: dict[str, str], cookie_names: list[str],
                     body: str) -> list[Technology]:
    """Run the full signature database over one response."""
    acc: _Accumulator = _Accumulator()

    # X-Frame-Options: SAMEORIGIN is a weak Django-ism (admin sites)
    xfo = headers.get("x-frame-options", "")
    if xfo.upper() == "SAMEORIGIN":
        acc.add("Django", "framework", "", 20,
                "X-Frame-Options: SAMEORIGIN (weak signal)")

    _analyze_server_headers(headers, acc)
    _analyze_cookies(cookie_names, acc)
    _analyze_meta(body, acc)
    _analyze_scripts(body, acc)
    _analyze_body_errors(body, acc)

    # Drop very low-confidence noise.
    result = [t for t in acc.values() if t.confidence >= 30]
    result.sort(key=lambda t: (-t.confidence, t.name))
    return result


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
async def fingerprint(url: str, timeout: int = 10) -> list[Technology]:
    """Fetch url and return all detected technologies."""
    if "://" not in url:
        url = f"https://{url}"
    try:
        async with httpx.AsyncClient(
            follow_redirects=True,
            max_redirects=3,
            timeout=timeout,
            headers={"User-Agent": _USER_AGENT, "Accept": "text/html,*/*"},
        ) as client:
            response = await client.get(url)
    except httpx.HTTPError as exc:
        error(f"fingerprinter: request failed for {url}: {exc}")
        return []

    headers = {k.lower(): v for k, v in response.headers.items()}
    cookie_names = [c for c in response.cookies.keys()]
    # httpx cookie jar may miss attributes; also parse raw Set-Cookie.
    for raw in response.headers.get_list("set-cookie"):
        m = _RE_COOKIE_NAME.match(raw)
        if m and m.group(1) not in cookie_names:
            cookie_names.append(m.group(1))

    body = response.text or ""
    techs = analyze_response(headers, cookie_names, body)

    info(f"fingerprinter: {url} -> {len(techs)} technologies detected "
         f"({response.status_code}, {len(body)} bytes)")
    return techs


def format_stack(techs: list[Technology]) -> str:
    """Return a readable summary string like:
    Nginx 1.24 | PHP 8.1 | Laravel | Cloudflare
    """
    if not techs:
        return "no technologies detected"
    # Priority order for readability.
    order = {"web_server": 0, "language": 1, "framework": 2, "js_library": 3,
             "cdn_waf": 4, "database": 5}
    parts = []
    for t in sorted(techs, key=lambda x: (order.get(x.category, 9), -x.confidence)):
        label = f"{t.name} {t.version}".strip()
        parts.append(label)
    return " | ".join(parts)


# ---------------------------------------------------------------------------
# Persistence of vuln-implying findings
# ---------------------------------------------------------------------------
def save_findings(persister, scan_id: int, url: str,
                  techs: list[Technology]) -> int:
    """Persist findings for technologies that imply a vulnerability
    (e.g. an outdated PHP version). Uses persister.add_finding.
    Returns the number of findings saved."""
    saved = 0
    try:
        add_finding = persister.add_finding
    except AttributeError:
        warn("fingerprinter: persister has no add_finding; skipping persistence")
        return 0

    for tech in techs:
        note = _is_outdated(tech.name, tech.version)
        if note:
            add_finding(
                scan_id=scan_id,
                severity="medium",
                category="outdated_software",
                title=f"Outdated {tech.name} ({tech.version})",
                url=url,
                parameter="",
                evidence=tech.evidence,
                detail=f"{note} Evidence: {tech.evidence}",
                module="fingerprinter",
            )
            saved += 1
            _find(f"fingerprinter: finding saved - outdated {tech.name} {tech.version}")

    if saved:
        info(f"fingerprinter: {saved} finding(s) persisted for {url}")
    return saved


# ---------------------------------------------------------------------------
# Standalone entry point
# ---------------------------------------------------------------------------
async def _run_cli(target: str, db_path: Optional[str]) -> None:
    techs = await fingerprint(target)
    if not techs:
        warn("No technologies detected (unreachable or no signatures matched).")
        return

    print(f"\n{format_stack(techs)}\n")
    for t in techs:
        print(f"  [{t.category:11}] {t.name:<18} "
              f"v{t.version or '-':<12} conf={t.confidence}%  {t.evidence[:90]}")

    if db_path:
        try:
            from asur.core.persister import ScanPersister
            from pathlib import Path
            pers = ScanPersister(Path(db_path))
            domain = target.split("://")[-1].split("/")[0]
            scan_id = pers.init_scan(domain, domain, authorized=True)
            save_findings(pers, scan_id, str(target), techs)
            pers.complete_scan(scan_id)
            pers.close()
        except ImportError:
            warn("asur.core.persister unavailable; cannot persist findings.")


def main() -> None:
    args = sys.argv[1:]
    if not args or args[0] in ("-h", "--help"):
        print(__doc__)
        sys.exit(0)
    target = args[0]
    db_path = None
    if "--db" in args:
        db_path = args[args.index("--db") + 1]
    asyncio.run(_run_cli(target, db_path))


if __name__ == "__main__":
    main()
