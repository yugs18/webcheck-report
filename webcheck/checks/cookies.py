"""Cookie attribute findings — values are never read into reports."""

from __future__ import annotations

import re
from collections.abc import Sequence
from http.cookies import CookieError, SimpleCookie

from ..models import Finding, make_finding

_RESERVED_SECURITY_NAMES = frozenset({"httponly", "samesite", "secure"})
_COOKIE_NAME = re.compile(r"^(\s*)(?P<name>[A-Za-z]+)(\s*=)")


def _parse_cookie(
    raw_cookie: str,
) -> tuple[bool | None, str | None, bool | None] | None:
    """Return security attributes for one syntactically parseable cookie.

    ``SimpleCookie`` keeps text inside the cookie name or value separate from
    the reserved attributes, including when the value is quoted.
    """
    # SimpleCookie reserves these names for attributes and rejects a cookie
    # whose actual name collides with one. Rename only that first name token
    # before parsing; this leaves quoted values and the attribute section to
    # the standard parser.
    name_match = _COOKIE_NAME.match(raw_cookie)
    if name_match and name_match.group("name").lower() in _RESERVED_SECURITY_NAMES:
        raw_cookie = (
            raw_cookie[: name_match.start("name")]
            + "webcheck_cookie"
            + raw_cookie[name_match.end("name") :]
        )

    parsed = SimpleCookie()
    try:
        parsed.load(raw_cookie)
    except CookieError:
        return None
    if not parsed:
        return None

    morsel = next(iter(parsed.values()))
    same_site = morsel["samesite"]
    if not same_site:
        same_site = None
    elif isinstance(same_site, str) and same_site.lower() in {
        "lax",
        "strict",
        "none",
    }:
        same_site = same_site.lower()
    else:
        same_site = "invalid"

    raw_httponly = morsel["httponly"]
    httponly = True if raw_httponly is True else False if raw_httponly == "" else None
    raw_secure = morsel["secure"]
    secure = True if raw_secure is True else False if raw_secure == "" else None

    return httponly, same_site, secure


def cookie_row(raw_cookie: str | Sequence[str], final_url: str) -> Finding | None:
    """Evaluate Set-Cookie attributes (Secure/HttpOnly/SameSite).

    Only the presence of attributes is inspected; cookie names and values
    never enter the finding. Multiple header values are evaluated
    independently. Returns ``None`` when no cookie was sent.
    """
    if isinstance(raw_cookie, str):
        raw_cookies = [raw_cookie] if raw_cookie else []
    else:
        raw_cookies = [value for value in raw_cookie if value]
    if not raw_cookies:
        return None
    if raw_cookies == ["duplicate"]:
        return make_finding(
            "Cookies",
            "Set-Cookie sent more than once; attributes not evaluated",
            severity="Informational",
            state="info",
            confidence="low",
        )

    parsed_cookies = [_parse_cookie(value) for value in raw_cookies]
    malformed = sum(result is None for result in parsed_cookies)
    valid_cookies = [result for result in parsed_cookies if result is not None]
    if not valid_cookies:
        return make_finding(
            "Cookies",
            f"{len(raw_cookies)} cookie"
            f"{'s' if len(raw_cookies) != 1 else ''} · attributes malformed; not evaluated",
            "Correct the malformed Set-Cookie header and set HttpOnly and SameSite.",
            severity="Low",
            state="warning",
            confidence="low",
        )

    # A malformed cookie cannot establish that any protection is present.
    total = len(raw_cookies)
    has_httponly_count = sum(result[0] is True for result in valid_cookies)
    same_site_values = [result[1] for result in valid_cookies]
    has_same_site_count = sum(
        value is not None and value != "invalid" for value in same_site_values
    )
    has_secure_count = sum(result[2] is True for result in valid_cookies)
    malformed_attribute_cookies = sum(
        result[0] is None or result[1] == "invalid" or result[2] is None
        for result in valid_cookies
    )
    missing = []
    if has_httponly_count != total:
        missing.append("HttpOnly")
    if has_same_site_count != total:
        missing.append("SameSite")
    if final_url.startswith("https:") and has_secure_count != total:
        missing.append("Secure")
    if total == 1:
        same_site = same_site_values[0]
        evidence = (
            "1 cookie · HttpOnly "
            + (
                "yes"
                if has_httponly_count
                else "malformed"
                if valid_cookies[0][0] is None
                else "no"
            )
            + " · SameSite "
            + (same_site if same_site is not None else "not set")
            + " · Secure "
            + (
                "yes"
                if has_secure_count
                else "malformed"
                if valid_cookies[0][2] is None
                else "no"
            )
        )
    else:
        evidence = (
            f"{total} cookies · HttpOnly {has_httponly_count}/{total}"
            f" · SameSite {has_same_site_count}/{total}"
            f" · Secure {has_secure_count}/{total}"
        )
    if malformed:
        evidence += f" · {malformed} malformed"
    if malformed_attribute_cookies:
        evidence += f" · {malformed_attribute_cookies} with malformed attributes"
    return make_finding(
        "Cookies",
        evidence,
        f"Set {', '.join(missing)} on this cookie." if missing else "",
        severity="Low" if missing else "Informational",
        state="warning" if missing else "pass",
        confidence="medium",
    )
