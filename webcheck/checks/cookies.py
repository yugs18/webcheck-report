"""Cookie attribute findings — values are never read into reports."""

from __future__ import annotations

import re

from ..models import Finding, make_finding


def cookie_row(raw_cookie: str, final_url: str) -> Finding | None:
    """Evaluate Set-Cookie attributes (Secure/HttpOnly/SameSite).

    Only the presence of attributes is inspected; cookie names and values
    never enter the finding. Returns ``None`` when no cookie was sent.
    """
    if not raw_cookie:
        return None
    if raw_cookie == "duplicate":
        return make_finding(
            "Cookies",
            "Set-Cookie sent more than once; attributes not evaluated",
            severity="Informational",
            state="info",
            confidence="low",
        )

    lowered = raw_cookie.lower()
    has_httponly = "httponly" in lowered
    same_site = re.search(r"samesite\s*=\s*([a-z]+)", lowered)
    has_secure = bool(re.search(r"(?:^|;)\s*secure\s*(?:;|$)", lowered))
    missing = []
    if not has_httponly:
        missing.append("HttpOnly")
    if same_site is None:
        missing.append("SameSite")
    if final_url.startswith("https:") and not has_secure:
        missing.append("Secure")
    evidence = (
        "1 cookie · HttpOnly "
        + ("yes" if has_httponly else "no")
        + " · SameSite "
        + (same_site.group(1) if same_site else "not set")
        + " · Secure "
        + ("yes" if has_secure else "no")
    )
    return make_finding(
        "Cookies",
        evidence,
        f"Set {', '.join(missing)} on this cookie." if missing else "",
        severity="Low" if missing else "Informational",
        state="warning" if missing else "pass",
        confidence="medium",
    )
