"""
asur.modules.login_detector
Identify login forms, probe them with test credentials, and extract auth tokens.

Workflow
--------
1.  score_login_form(form)       — score 0-100; higher = more likely a login form.
2.  probe_login(form, ...)       — POST test credentials, capture request + response.
3.  find_and_probe_login(forms)  — pick the best-scoring form (≥ 30) and probe it.
"""
from __future__ import annotations

import asyncio
import json
import sys
import time
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urlencode, urlparse

import httpx

from asur.core import logger as log
from asur.modules.crawler import Form, FormField

# ---------------------------------------------------------------------------
# Result dataclass
# ---------------------------------------------------------------------------

@dataclass
class LoginProbeResult:
    form: Form                      # the form that was tested
    target_url: str                 # where the POST was sent
    request_headers: dict           # headers sent
    request_body: str               # raw POST body (URL-encoded)
    response_status: int
    response_headers: dict
    response_body: str              # first 5 000 chars
    response_time_ms: float
    auth_tokens: list[dict]         # [{type, name, value, location}]
    redirect_url: str               # Location header value if 301/302
    success_indicators: list[str]   # reasons we think auth succeeded
    failure_indicators: list[str]   # error messages found in body
    is_redirected: bool             # got a 3xx after POST
    raw_request: str                # curl-style command for display


# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------

#: Username-like field names (lowercase).
_USERNAME_NAMES = frozenset(
    {"username", "user", "email", "login", "uname", "userid", "user_id", "email_address"}
)

#: Remember-me field names (lowercase, stripped of separators).
_REMEMBER_NAMES = frozenset({"remember_me", "rememberme", "keep_logged", "remember", "keeploggedin"})

#: CSRF-token field names (lowercase).
_CSRF_NAMES = frozenset(
    {
        "csrf_token", "csrftoken", "_token", "authenticity_token",
        "_csrf", "csrf", "xsrf_token", "xsrftoken",
    }
)

#: Captcha field name fragments.
_CAPTCHA_FRAGMENTS = ("captcha", "recaptcha", "g-recaptcha", "h-captcha", "turnstile")

#: Keyword sets for action/URL scoring.
_ACTION_KEYWORDS = frozenset({"login", "signin", "sign-in", "auth", "session", "account"})
_URL_KEYWORDS    = frozenset({"login", "signin", "sign-in", "auth", "account"})


def score_login_form(form: Form) -> int:
    """Score a form 0-100 for how likely it is a login form.

    Higher = more likely login form.
    """
    score = 0
    names_lower  = [f.name.lower() for f in form.fields]
    types_lower  = [f.field_type.lower() for f in form.fields]
    names_normed = [n.replace("-", "_").replace(".", "_") for n in names_lower]

    # +40 — has a password field
    if "password" in types_lower:
        score += 40

    # +20 — has a username-like field
    if any(n in _USERNAME_NAMES for n in names_lower):
        score += 20

    # +15 — form action URL contains a login-related keyword
    action_path = urlparse(form.action).path.lower()
    if any(kw in action_path for kw in _ACTION_KEYWORDS):
        score += 15

    # +10 — page URL contains a login-related keyword
    page_path = urlparse(form.url).path.lower()
    if any(kw in page_path for kw in _URL_KEYWORDS):
        score += 10

    # +5 — has a remember-me checkbox
    if any(n in _REMEMBER_NAMES for n in names_normed):
        score += 5

    # +5 — has a CSRF token hidden field
    if any(n in _CSRF_NAMES for n in names_lower):
        score += 5

    # +5 — method is POST
    if form.method.upper() == "POST":
        score += 5

    # +5 — total injectable fields ≤ 4 (login forms are simple)
    if len(form.injectable_fields) <= 4:
        score += 5

    # -10 — has a captcha field (harder to test automatically)
    if any(
        any(frag in n for frag in _CAPTCHA_FRAGMENTS)
        for n in names_lower
    ):
        score -= 10

    return max(0, min(score, 100))


# ---------------------------------------------------------------------------
# Token detection helpers
# ---------------------------------------------------------------------------

def _is_jwt(value: str) -> bool:
    """Return True if value looks like a JWT (three base64url segments)."""
    return value.startswith("eyJ") and value.count(".") == 2


_SESSION_NAME_FRAGMENTS = (
    "session", "sess", "sid", "phpsessid", "jsessionid",
    "asp.net_sessionid", "connect.sid", "token", "auth",
)


def _detect_tokens_from_response(response: httpx.Response) -> list[dict]:
    """Extract auth-token candidates from Set-Cookie headers and JSON body."""
    tokens: list[dict] = []

    # --- Set-Cookie ---
    for raw_cookie in response.headers.get_list("set-cookie"):
        # raw_cookie: "name=value; Path=/; HttpOnly; ..."
        try:
            cookie_part = raw_cookie.split(";")[0].strip()
            if "=" not in cookie_part:
                continue
            name, _, value = cookie_part.partition("=")
            name  = name.strip()
            value = value.strip()
        except Exception:
            continue

        name_lower = name.lower()

        if _is_jwt(value):
            tokens.append(
                {"type": "jwt", "name": name, "value": value[:80] + "…", "location": "cookie"}
            )
        elif any(frag in name_lower for frag in _SESSION_NAME_FRAGMENTS) and len(value) >= 8:
            tokens.append(
                {"type": "session_cookie", "name": name, "value": value[:80], "location": "cookie"}
            )

    # --- Authorization header in response (unusual but possible) ---
    auth_header = response.headers.get("authorization", "")
    if auth_header:
        tokens.append(
            {"type": "authorization_header", "name": "Authorization", "value": auth_header[:80], "location": "response_header"}
        )

    # --- JSON body ---
    _JSON_TOKEN_KEYS = {"token", "access_token", "jwt", "auth_token", "id_token", "refresh_token"}
    body_text = response.text[:5000]
    try:
        body_json = json.loads(body_text)
        if isinstance(body_json, dict):
            for key, val in body_json.items():
                if key.lower() in _JSON_TOKEN_KEYS and isinstance(val, str) and val:
                    token_type = "jwt" if _is_jwt(val) else "api_token"
                    tokens.append(
                        {"type": token_type, "name": key, "value": val[:80], "location": "response_body_json"}
                    )
    except (json.JSONDecodeError, ValueError):
        pass

    return tokens


# ---------------------------------------------------------------------------
# Indicator detection helpers
# ---------------------------------------------------------------------------

_SUCCESS_BODY_FRAGMENTS = frozenset({"\"token\"", "access_token", "jwt"})
_FAILURE_BODY_FRAGMENTS = (
    "invalid password",
    "incorrect password",
    "wrong credentials",
    "login failed",
    "authentication failed",
    "invalid credentials",
    "invalid username",
    "invalid email",
    "account not found",
    "user not found",
    "error",
)


def _detect_success_indicators(
    response: httpx.Response,
    redirect_url: str,
    auth_tokens: list[dict],
) -> list[str]:
    indicators: list[str] = []

    if response.status_code in (301, 302, 303, 307, 308):
        indicators.append(f"HTTP {response.status_code} redirect after POST")

    for kw in ("dashboard", "welcome", "home", "profile", "portal"):
        if kw in redirect_url.lower():
            indicators.append(f"Redirect URL contains '{kw}': {redirect_url}")

    if auth_tokens:
        types = ", ".join(t["type"] for t in auth_tokens)
        indicators.append(f"Auth token(s) detected in response ({types})")

    body_lower = response.text[:5000].lower()
    for fragment in _SUCCESS_BODY_FRAGMENTS:
        if fragment in body_lower:
            indicators.append(f"Response body contains '{fragment}'")

    return indicators


def _detect_failure_indicators(response: httpx.Response) -> list[str]:
    body_lower = response.text[:5000].lower()
    found: list[str] = []
    for fragment in _FAILURE_BODY_FRAGMENTS:
        if fragment in body_lower:
            found.append(f"Response body contains '{fragment}'")
    return found


# ---------------------------------------------------------------------------
# Form data builder
# ---------------------------------------------------------------------------

def _build_form_data(form: Form, creds: tuple[str, str]) -> dict[str, str]:
    """
    Return a dict of field-name → value for the POST body.

    - Username-like fields → creds[0]
    - Password fields      → creds[1]
    - Hidden fields        → kept as-is (CSRF tokens, etc.)
    - Everything else      → empty string (keeps the field present)
    """
    data: dict[str, str] = {}
    username_assigned = False

    for f in form.fields:
        name_lower  = f.name.lower()
        name_normed = name_lower.replace("-", "_").replace(".", "_")

        if f.field_type == "password":
            data[f.name] = creds[1]

        elif f.field_type == "hidden":
            # Preserve hidden field values (CSRF tokens, etc.)
            data[f.name] = f.value

        elif name_lower in _USERNAME_NAMES and not username_assigned:
            data[f.name] = creds[0]
            username_assigned = True

        elif f.field_type in ("submit", "button", "image", "reset", "file"):
            # Don't include non-data fields
            pass

        else:
            # Remaining visible fields (email, text, etc.) — assign username
            # to the first one if no explicit username field was found yet.
            if not username_assigned:
                data[f.name] = creds[0]
                username_assigned = True
            else:
                data[f.name] = f.value or ""

    return data


# ---------------------------------------------------------------------------
# Curl-style request string
# ---------------------------------------------------------------------------

def _build_raw_request(
    url: str,
    headers: dict,
    body: str,
) -> str:
    """Return a curl-style command string for display purposes."""
    header_flags = " ".join(f"-H '{k}: {v}'" for k, v in headers.items())
    return f"curl -X POST '{url}' {header_flags} -d '{body}'"


# ---------------------------------------------------------------------------
# Main probe function
# ---------------------------------------------------------------------------

async def probe_login(
    form: Form,
    test_creds: tuple[str, str] = ("admin", "admin"),
    timeout: int = 10,
) -> LoginProbeResult:
    """Submit form with test_creds, capture everything.

    Uses follow_redirects=False so we can record the redirect Location header
    rather than transparently following it.
    """
    target_url = form.action if form.action else form.url

    form_data = _build_form_data(form, test_creds)
    request_body = urlencode(form_data)

    request_headers: dict[str, str] = {
        "Content-Type": form.enctype or "application/x-www-form-urlencoded",
        "User-Agent": "asur-login-detector/1.0",
        "Accept": "text/html,application/xhtml+xml,application/json,*/*",
    }

    log.info(f"Probing login form: POST {target_url}  ({len(form_data)} field(s))")

    response_status   = 0
    response_headers  = {}
    response_body_raw = ""
    response_time_ms  = 0.0
    redirect_url      = ""
    is_redirected     = False
    auth_tokens: list[dict] = []
    success_indicators: list[str] = []
    failure_indicators: list[str] = []

    try:
        async with httpx.AsyncClient(
            verify=False,
            follow_redirects=False,
        ) as client:
            t0 = time.monotonic()
            response = await client.post(
                target_url,
                data=form_data,
                headers=request_headers,
                timeout=timeout,
            )
            response_time_ms = (time.monotonic() - t0) * 1000

        response_status  = response.status_code
        response_headers = dict(response.headers)
        response_body_raw = response.text[:5000]

        redirect_url  = response.headers.get("location", "")
        is_redirected = response.status_code in (301, 302, 303, 307, 308)

        auth_tokens        = _detect_tokens_from_response(response)
        success_indicators = _detect_success_indicators(response, redirect_url, auth_tokens)
        failure_indicators = _detect_failure_indicators(response)

        if is_redirected:
            log.success(f"Got redirect {response.status_code} → {redirect_url}")
        if auth_tokens:
            log.find(f"Auth token(s) detected: {[t['type'] for t in auth_tokens]}")
        if failure_indicators:
            log.dim(f"  Failure indicators: {failure_indicators[:3]}")

    except httpx.TimeoutException:
        log.warn(f"Timeout probing {target_url}")
    except httpx.RequestError as exc:
        log.error(f"Request error probing {target_url}: {exc}")

    raw_request = _build_raw_request(target_url, request_headers, request_body)

    return LoginProbeResult(
        form=form,
        target_url=target_url,
        request_headers=request_headers,
        request_body=request_body,
        response_status=response_status,
        response_headers=response_headers,
        response_body=response_body_raw,
        response_time_ms=round(response_time_ms, 2),
        auth_tokens=auth_tokens,
        redirect_url=redirect_url,
        success_indicators=success_indicators,
        failure_indicators=failure_indicators,
        is_redirected=is_redirected,
        raw_request=raw_request,
    )


# ---------------------------------------------------------------------------
# High-level helper
# ---------------------------------------------------------------------------

async def find_and_probe_login(
    forms: list[Form],
    base_url: str,
    timeout: int = 10,
) -> Optional[LoginProbeResult]:
    """Score all forms, pick the best login candidate (score ≥ 30), probe it.

    Returns None if no suitable login form is found.
    """
    if not forms:
        log.warn("find_and_probe_login: no forms provided")
        return None

    scored = sorted(
        ((score_login_form(f), f) for f in forms),
        key=lambda pair: pair[0],
        reverse=True,
    )

    best_score, best_form = scored[0]
    log.info(
        f"Best login-form candidate: score={best_score}  "
        f"action={best_form.action!r}  method={best_form.method}"
    )

    if best_score < 30:
        log.warn(f"No login form found (best score={best_score}, threshold=30)")
        return None

    return await probe_login(best_form, timeout=timeout)


# ---------------------------------------------------------------------------
# CLI entry point: python -m asur.modules.login_detector <url>
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import asyncio

    if len(sys.argv) < 2:
        print("Usage: python -m asur.modules.login_detector <target_url> [username] [password]")
        sys.exit(1)

    target  = sys.argv[1]
    uname   = sys.argv[2] if len(sys.argv) > 2 else "admin"
    passwd  = sys.argv[3] if len(sys.argv) > 3 else "admin"

    async def _main() -> None:
        from asur.modules.crawler import crawl

        log.info(f"Crawling {target} to discover forms …")
        _urls, forms = await crawl(target, max_pages=20, max_depth=2)

        if not forms:
            log.warn("No forms found on target.")
            return

        log.info(f"Found {len(forms)} form(s). Scoring for login candidates …")
        for form in forms:
            s = score_login_form(form)
            log.dim(f"  score={s:3d}  method={form.method}  action={form.action}")

        result = await find_and_probe_login(forms, base_url=target)

        if result is None:
            log.warn("No login form found or score too low.")
            return

        # Pretty-print the result
        print()
        print("=" * 70)
        print("LOGIN PROBE RESULT")
        print("=" * 70)
        print(f"Target URL       : {result.target_url}")
        print(f"Response status  : {result.response_status}")
        print(f"Response time    : {result.response_time_ms:.1f} ms")
        print(f"Is redirected    : {result.is_redirected}  →  {result.redirect_url or '—'}")
        print()
        print("--- Raw request ---")
        print(result.raw_request)
        print()
        print("--- Request body ---")
        print(result.request_body)
        print()
        print("--- Response headers ---")
        for k, v in result.response_headers.items():
            print(f"  {k}: {v}")
        print()
        print("--- Auth tokens ---")
        if result.auth_tokens:
            for tok in result.auth_tokens:
                print(f"  [{tok['type']}] {tok['name']} = {tok['value']}  (from {tok['location']})")
        else:
            print("  None detected")
        print()
        print("--- Success indicators ---")
        for ind in result.success_indicators or ["None"]:
            print(f"  + {ind}")
        print()
        print("--- Failure indicators ---")
        for ind in result.failure_indicators or ["None"]:
            print(f"  - {ind}")
        print()
        print("--- Response body (first 1000 chars) ---")
        print(result.response_body[:1000])
        print("=" * 70)

    asyncio.run(_main())
