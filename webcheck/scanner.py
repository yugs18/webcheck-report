"""Assessment orchestrator: bounded redirect following, checks, assembly.

The scanner validates and fetches a single authorized URL (plus its
same-host redirect chain), runs every check against the final response,
probes a few standard configuration files on the same origin, and returns
one report dictionary. It never crawls, never follows cross-host
redirects, and never probes an unsolicited scheme.
"""

from __future__ import annotations

import re
import time
from datetime import UTC, datetime
from urllib.parse import urljoin, urlsplit

from .checks.availability import availability_row, performance_row, transport_row
from .checks.cookies import cookie_row
from .checks.dns import dns_summary
from .checks.headers import header_rows
from .checks.html import html_rows, indicators
from .checks.tls import tls_row, upgrade_row
from .models import REPORT_SCHEMA, Finding, make_finding, safe_error, score
from .network import (
    Probe,
    _validate_timeout,
    check_url,
    is_loopback_url,
    same_origin,
    target,
)

# Total assessment budget, including redirect hops and auxiliary probes.
ASSESSMENT_DEADLINE_SECONDS = 20.0
_HOP_SPACING_SECONDS = 0.5
_MAX_HOPS = 5


def _origin_of(url: str) -> str:
    """Return scheme://host[:port] for building same-origin auxiliary URLs."""
    parts = urlsplit(url)
    host = parts.hostname or ""
    display = f"[{host}]" if ":" in host else host
    port = parts.port
    default = 443 if parts.scheme == "https" else 80
    if port is not None and port != default:
        display = f"{display}:{port}"
    return f"{parts.scheme}://{display}"


def _aux_probe(origin: str, suffix: str, deadline: float, allow_local: bool):
    """Bounded same-origin GET for a standard configuration file.

    Headers only — no body is read and redirects are not followed. Every
    outcome becomes evidence; this helper never raises, so a failed
    auxiliary probe can never fail the assessment itself.
    """
    remaining = deadline - time.monotonic()
    if remaining < 2.5:
        return "info", "Not checked — time budget"
    try:
        result = check_url(
            origin + suffix,
            min(2.5, remaining),
            probe=None,
            allow_local=allow_local,
        )
    except Exception:
        return "info", "Not checked — probe failure"
    if result["error"]:
        return "info", f"Unavailable — {safe_error(result['error'])}"
    status = result["status_code"]
    if status == 200:
        return "pass", "HTTP 200"
    if status == 404:
        return "info", "Not provided (HTTP 404)"
    return "info", f"HTTP {status}"


def assess(
    url: str,
    allow_local: bool = False,
    progress=None,
    timeout: float = ASSESSMENT_DEADLINE_SECONDS,
) -> dict:
    """Run a full assessment of one authorized URL.

    Args:
        url: Authorized target URL.
        allow_local: Explicit opt-in for loopback targets (``localhost``,
            ``127.0.0.0/8``, ``::1``). When true and *url* is loopback, the
            strict local policy applies: loopback-only resolution, any
            explicit port, and exact same-origin redirects. Public targets
            keep the public policy either way. Never inferred.
        progress: Optional callback receiving short status strings for CLI
            progress display; never receives secrets or response bodies.
        timeout: Overall assessment budget in seconds (5–120 from the CLI).

    Returns:
        A report dict (see ``REPORT_SCHEMA`` fields): target metadata,
        redirect chain, findings, score, summary and limitations.
    """

    timeout = _validate_timeout(timeout)

    def emit(message: str) -> None:
        if progress is not None:
            progress(message)

    emit("Validating target")
    local_mode = bool(allow_local and is_loopback_url(url))
    current = initial = target(url, allow_local=allow_local)
    started = datetime.now(UTC).isoformat()
    seen: set[str] = set()
    chain: list[dict] = []
    rows: list[Finding] = []
    problem = ""
    deadline = time.monotonic() + timeout

    def add(
        title,
        evidence,
        remediation="",
        severity="Informational",
        state="pass",
        confidence="high",
        suffix="",
    ):
        rows.append(
            make_finding(
                title,
                evidence,
                remediation,
                severity=severity,
                state=state,
                confidence=confidence,
                suffix=suffix,
            )
        )

    for hop in range(_MAX_HOPS):
        if current in seen:
            problem = "Redirect loop"
            break
        seen.add(current)
        if hop:
            time.sleep(_HOP_SPACING_SECONDS)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            problem = "Time budget exceeded"
            break
        emit(f"Requesting {current}" if hop == 0 else "Following redirect")
        p = Probe(local=local_mode)
        # The probe carries the destination policy (local vs public).
        result = check_url(current, min(remaining, 8), probe=p)
        status = result["status_code"]
        chain.append(
            dict(
                url=current, status=status, seconds=result["elapsed_seconds"], **p.data
            )
        )
        if result["error"]:
            problem = safe_error(result["error"])
            break
        if "tls" in p.data:
            add_row = tls_row(p.data["tls"], hop)
            # Distinguish per-hop rows on redirect chains: identical certs
            # otherwise render as visually indistinguishable cards.
            add_row.evidence = f"{add_row.evidence} · {current}"
            rows.append(add_row)
        if status not in (301, 302, 303, 307, 308):
            break
        if hop == _MAX_HOPS - 1:
            problem = "Redirect limit exceeded"
            break
        location = p.headers.get("location", "")
        try:
            if (
                not location
                or location.startswith("///")
                or not location.isprintable()
                or "\\" in location
                or re.match(r"(?i)^https?:(?!//)", location)
            ):
                raise ValueError
            next_url = target(urljoin(current, location), allow_local=allow_local)
            if current.startswith("https:") and next_url.startswith("http:"):
                problem = "HTTPS downgrade blocked"
                break
            if local_mode and not same_origin(next_url, initial):
                # Strict same-target rule: a redirect cannot walk to another
                # local port or host.
                problem = "Local redirect left the original origin"
                break
            if urlsplit(next_url).hostname != urlsplit(initial).hostname:
                problem = "Cross-host redirect blocked"
                break
        except ValueError:
            problem = "Unsupported or unsafe redirect"
            break
        if current.startswith("http:") and next_url.startswith("https:"):
            rows.append(upgrade_row(status))
        current = next_url

    final = chain[-1]["url"]
    ok = not problem and status is not None and 200 <= status < 300
    observations: dict = indicators(p.html) if ok and p.html else {}

    emit("Analyzing response")
    rows.append(availability_row(status, problem, result["elapsed_seconds"], ok))
    if ok:
        transport = transport_row(final, local_mode)
        if transport is not None:
            rows.append(transport)
        rows.extend(header_rows(p.headers, final))

        rows.extend(
            html_rows(
                p.html,
                bool(p.data.get("truncated")),
                p.headers,
                final,
                observations,
                local_mode,
            )
        )

        cookie_values = p.set_cookies or p.headers.get("set-cookie", "")
        cookie = cookie_row(cookie_values, final)
        if cookie is not None:
            rows.append(cookie)

        rows.append(performance_row(p.data))

        if deadline - time.monotonic() < 4.0:
            rows.append(
                make_finding(
                    "Auxiliary checks",
                    "robots.txt, sitemap.xml and favicon not checked — time budget",
                    severity="Informational",
                    state="info",
                )
            )
        else:
            emit("Checking auxiliary files")
            origin = _origin_of(final)
            for title, suffix in (
                ("robots.txt", "/robots.txt"),
                ("Sitemap", "/sitemap.xml"),
            ):
                aux_state, aux_evidence = _aux_probe(
                    origin, suffix, deadline, allow_local
                )
                aux_remediation = (
                    "Add robots.txt if crawler guidance is needed."
                    if title == "robots.txt"
                    and aux_state == "info"
                    and "404" in aux_evidence
                    else ""
                )
                rows.append(
                    make_finding(
                        title,
                        aux_evidence,
                        aux_remediation,
                        severity="Informational",
                        state=aux_state,
                    )
                )
            if observations.get("icons"):
                rows.append(make_finding("Favicon", "Linked from the page HTML"))
            else:
                aux_state, aux_evidence = _aux_probe(
                    origin, "/favicon.ico", deadline, allow_local
                )
                rows.append(
                    make_finding(
                        "Favicon",
                        aux_evidence,
                        severity="Informational",
                        state=aux_state,
                    )
                )

    findings = [f.to_dict() for f in rows]
    html_available = (
        ok
        and p.html is not None
        and not (p.data.get("truncated") and "</head>" not in p.html.lower())
    )
    coverage = 100 if html_available else (50 if ok else 0)
    limitations = (
        "Authorized single URL, observed scheme and same-host redirects only. "
        "Header heuristics and first 128 KiB of static UTF-8 HTML; no browser, "
        "crawl or exploit tests. Not a security certification."
    )
    if local_mode:
        limitations += (
            " Loopback target: assessed from this machine only; redirects had to"
            " stay on the same origin and auxiliary files were probed on that"
            " origin alone."
        )

    if not ok and status is not None and not problem:
        limitations += (
            f" Main response was HTTP {status}: header, cookie, and"
            " page-content checks run only on successful (2xx) responses,"
            " so they were skipped for this assessment."
        )

    emit("Finalizing report")
    return {
        "schema": REPORT_SCHEMA,
        "url": initial,
        "utc": started,
        "final": final,
        "mode": "loopback" if local_mode else "public",
        "coverage": coverage,
        "complete": bool(html_available and not p.data.get("truncated")),
        "observations": observations,
        "dns": dns_summary(p.data),
        "chain": chain,
        "score": score(findings),
        "findings": findings,
        "summary": {
            state: sum(f["state"] == state for f in findings)
            for state in ("pass", "fail", "warning", "info")
        },
        "limitations": limitations,
    }


__all__ = ["ASSESSMENT_DEADLINE_SECONDS", "assess"]
