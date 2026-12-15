"""HTTP security-header findings with quality evaluation (not presence alone)."""

from __future__ import annotations

import re

from ..models import Finding, make_finding

# Documented remediation for each governed response header.
RULES = {
    "strict-transport-security": (
        "Set a positive max-age after confirming HTTPS works; aim for one year."
    ),
    "content-security-policy": (
        "Restrict script and default sources; test in report-only mode first."
    ),
    "x-content-type-options": "Use nosniff with accurate content types.",
    "x-frame-options": (
        "Review embedding needs; set DENY or SAMEORIGIN, or use CSP frame-ancestors."
    ),
    "referrer-policy": (
        "Limit cross-site referrer detail, for example strict-origin-when-cross-origin."
    ),
    "permissions-policy": "Explicitly restrict unused browser capabilities.",
}


def quality(name: str, value: str) -> str:
    """Classify a governed header value: ok / review / weak / misconfigured / missing / ambiguous."""
    v = value.strip().lower()
    if not v:
        return "missing"
    if v == "duplicate":
        return "ambiguous"
    if name == "strict-transport-security":
        match = re.fullmatch(
            r"max-age\s*=\s*(\d{1,12})(?:\s*;\s*(?:includesubdomains|preload))*;?",
            v,
        )
        if not match:
            return "misconfigured"
        return "ok" if int(match[1]) >= 31536000 else "weak"
    if name == "content-security-policy":
        directives = [s.split() for s in v.split(";") if s.strip()]
        if not directives or not any(
            d[0]
            in (
                "default-src",
                "script-src",
                "frame-ancestors",
                "object-src",
                "style-src",
                "img-src",
                "base-uri",
                "upgrade-insecure-requests",
            )
            for d in directives
        ):
            return "misconfigured"
        sources = [
            d
            for d in directives
            if d[0] in ("script-src", "default-src", "script-src-elem")
        ]
        if not sources or any(
            len(d) < 2
            or set(d)
            & {"'unsafe-inline'", "'unsafe-eval'", "*", "https:", "http:", "data:"}
            for d in sources
        ):
            return "weak"
        return (
            "ok"
            if all(
                all(token in ("'self'", "'none'") for token in d[1:]) for d in sources
            )
            else "review"
        )
    if name == "permissions-policy":
        if not re.fullmatch(
            r"[a-z-]+\s*=\s*(?:\*|\([^()]*\))(?:\s*,\s*[a-z-]+\s*=\s*(?:\*|\([^()]*\)))*",
            v,
        ):
            return "misconfigured"
        if "*" in v:
            return "weak"
        return (
            "ok"
            if all(
                re.fullmatch(
                    r"\s*(?:camera|microphone|geolocation|payment|usb|fullscreen)\s*=\s*\(\)",
                    part,
                )
                for part in v.split(",")
            )
            else "review"
        )
    if name == "referrer-policy" and v in (
        "unsafe-url",
        "origin-when-cross-origin",
        "no-referrer-when-downgrade",
        "origin",
    ):
        return "weak"
    allowed = {
        "x-content-type-options": ["nosniff"],
        "x-frame-options": ["deny", "sameorigin"],
        "referrer-policy": [
            "same-origin",
            "no-referrer",
            "strict-origin",
            "strict-origin-when-cross-origin",
        ],
    }
    return "ok" if v in allowed[name] else "misconfigured"


def header_rows(headers: dict[str, str], final_url: str) -> list[Finding]:
    """All header findings for the final response.

    Governed headers are evaluated for quality; COOP/CORP/COEP, server
    disclosure and CORS are evidence-based observations that never deduct
    from the score on their own.
    """
    rows: list[Finding] = []
    for key, fix in RULES.items():
        if key == "strict-transport-security" and final_url.startswith("http:"):
            continue  # not applicable over plaintext
        value = headers.get(key, "")
        verdict = quality(key, value)
        rows.append(
            make_finding(
                key,
                verdict
                + (
                    f" · {value[:110]}"
                    if value and key != "content-security-policy"
                    else ""
                ),
                fix if verdict != "ok" else "",
                severity=(
                    "Informational"
                    if verdict in ("ok", "review", "ambiguous")
                    else "Low"
                ),
                state="pass" if verdict == "ok" else "warning",
            )
        )

    for key, good, fix in (
        (
            "cross-origin-opener-policy",
            ("same-origin", "same-origin-popups"),
            "Set COOP to same-origin if this page needs opener isolation.",
        ),
        (
            "cross-origin-resource-policy",
            ("same-origin", "same-site"),
            "Confirm cross-origin readability of this document is intended.",
        ),
        (
            "cross-origin-embedder-policy",
            ("require-corp", "same-origin"),
            "Set COEP only if the page needs cross-origin isolation.",
        ),
    ):
        value = headers.get(key, "")
        if not value:
            rows.append(
                make_finding(
                    key,
                    "Not set",
                    severity="Informational",
                    state="info",
                    confidence="medium",
                )
            )
        else:
            state = "pass" if value.strip().lower() in good else "warning"
            rows.append(
                make_finding(
                    key,
                    value[:110],
                    "" if state == "pass" else fix,
                    severity="Informational",
                    state=state,
                    confidence="medium",
                )
            )

    banner_key = next(
        (
            k
            for k in ("server", "x-powered-by", "x-aspnet-version", "x-runtime")
            if headers.get(k)
        ),
        "",
    )
    if banner_key:
        rows.append(
            make_finding(
                "Server disclosure",
                f"{banner_key}: {headers[banner_key][:100]}",
                "Remove product and version banners if they are not required.",
                severity="Informational",
                state="info",
                confidence="medium",
            )
        )

    acao = headers.get("access-control-allow-origin", "")
    if acao:
        rows.append(
            make_finding(
                "Cross-origin resource sharing",
                f"Access-Control-Allow-Origin: {acao[:100]}",
                "Confirm cross-origin reads of this resource are intended.",
                severity="Informational",
                state="info",
                confidence="medium",
            )
        )
    return rows
