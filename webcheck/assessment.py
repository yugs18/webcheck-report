"""Evidence-based, single-page assessment for authorized URLs."""

import re
import time
from datetime import UTC, datetime
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

from .evidence import indicators
from .http_client import check_url
from .local_target import is_loopback_url, same_origin
from .probe import Probe, target

RULES = {
    "strict-transport-security": "Set a positive max-age after confirming HTTPS works; aim for one year.",
    "content-security-policy": "Restrict script and default sources; test in report-only mode first.",
    "x-content-type-options": "Use nosniff with accurate content types.",
    "x-frame-options": "Review embedding needs; set DENY or SAMEORIGIN, or use CSP frame-ancestors.",
    "referrer-policy": "Limit cross-site referrer detail, for example strict-origin-when-cross-origin.",
    "permissions-policy": "Explicitly restrict unused browser capabilities.",
}


MEANING = {
    "strict-transport-security": "HSTS tells returning browsers to require HTTPS.",
    "content-security-policy": "CSP constrains which resources the browser may load.",
    "x-content-type-options": "MIME sniffing can change how a browser interprets files.",
    "x-frame-options": "Framing policy limits embedding by other websites.",
    "referrer-policy": "Referrers can reveal the URL of the previous page.",
    "permissions-policy": "Browser capabilities can be restricted by policy.",
    "canonical": "Search engines use this hint to select the preferred URL.",
    "language": "Screen readers use this to choose pronunciation.",
    "title": "The title identifies the page in browser tabs and search results.",
    "description": "A useful summary can inform search snippets.",
    "viewport": "Viewport settings affect mobile page layout.",
    "robots": "Directives guide indexing; restrictions may be intentional.",
    "Availability": "A response from one location is not a measure of long-term uptime.",
    "Transport": "Plain HTTP does not protect traffic from modification in transit.",
    "Verified TLS": "The chain and hostname were accepted by the worker trust store.",
    "HTTPS upgrade": "The redirect specified the encrypted scheme.",
    "Page metadata": "No conclusion about missing individual tags is possible.",
    "cross-origin-opener-policy": (
        "COOP isolates this browsing context from cross-origin openers."
    ),
    "cross-origin-resource-policy": (
        "CORP declares which origins may read this response."
    ),
    "cross-origin-embedder-policy": (
        "COEP enables cross-origin isolation for shared browser features."
    ),
    "Server disclosure": (
        "Software banners can advertise versions that are useful to attackers."
    ),
    "Cross-origin resource sharing": (
        "CORS headers declare which other origins may read responses."
    ),
    "Cookies": "Cookie attributes determine how well cookies are isolated.",
    "Mixed content": (
        "Plain-HTTP subresources can be modified in transit on HTTPS pages."
    ),
    "Heading structure": "Headings define the document outline for readers.",
    "robots.txt": "robots.txt guides automated crawlers; gaps may be intentional.",
    "Sitemap": "A sitemap helps crawlers discover pages.",
    "Favicon": "The icon shown in browser tabs and bookmarks.",
    "Performance": "Observed timings from this single request and connection.",
    "Auxiliary checks": "Standard configuration files probed on the same origin.",
}

# Report section each check belongs to (Section 5 report structure).
CATEGORY = {
    "Availability": "Availability",
    "Transport": "Availability",
    "Verified TLS": "TLS",
    "HTTPS upgrade": "TLS",
    "strict-transport-security": "Headers",
    "content-security-policy": "Headers",
    "x-content-type-options": "Headers",
    "x-frame-options": "Headers",
    "referrer-policy": "Headers",
    "permissions-policy": "Headers",
    "cross-origin-opener-policy": "Headers",
    "cross-origin-resource-policy": "Headers",
    "cross-origin-embedder-policy": "Headers",
    "Server disclosure": "Headers",
    "Cross-origin resource sharing": "Headers",
    "Cookies": "Cookies",
    "title": "HTML",
    "description": "HTML",
    "language": "HTML",
    "viewport": "HTML",
    "canonical": "HTML",
    "robots": "HTML",
    "Page metadata": "HTML",
    "Mixed content": "HTML",
    "Heading structure": "HTML",
    "robots.txt": "Configuration",
    "Sitemap": "Configuration",
    "Favicon": "Configuration",
    "Performance": "Performance",
    "Auxiliary checks": "Configuration",
}


def quality(name: str, value: str) -> str:
    v = value.strip().lower()
    if not v:
        return "missing"
    if v == "duplicate":
        return "ambiguous"
    if name == "strict-transport-security":
        match = re.fullmatch(
            r"max-age\s*=\s*(\d{1,12})(?:\s*;\s*(?:includesubdomains|preload))*;?", v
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


class Head(HTMLParser):
    def __init__(self):
        super().__init__()
        self.values = {}
        self.title = False
        self.done = False

    def handle_starttag(self, tag, attrs):
        if tag == "body":
            self.done = True
        if self.done:
            return
        a = dict(attrs)
        if tag == "html":
            self.values["language"] = a.get("lang") or ""
        if tag == "title":
            self.title = True
        if tag == "link" and "canonical" in (a.get("rel") or "").lower().split():
            self.values["canonical"] = a.get("href") or ""
        if tag == "meta":
            key = (a.get("name") or "").lower()
            if key in ("description", "robots", "viewport"):
                self.values[key] = a.get("content") or ""

    def handle_data(self, data):
        if self.title and not self.done:
            self.values["title"] = (self.values.get("title", "") + data)[:250]

    def handle_endtag(self, tag):
        if tag == "title":
            self.title = False
        if tag == "head":
            self.done = True


def score(rows: list[dict]) -> int | None:
    if not any(r["name"] == "Availability" and r["state"] == "pass" for r in rows):
        return None
    return max(
        0,
        95
        - sum(
            {"High": 35, "Medium": 15, "Low": 4, "Informational": 0, "Critical": 60}[
                r["severity"]
            ]
            for r in rows
        ),
    )


def safe_error(message: str) -> str:
    for token, text in [
        ("mismatch", "TLS hostname mismatch"),
        ("expired", "TLS certificate expired"),
        ("certificate", "TLS certificate verification failed"),
        ("TLS", "TLS handshake failed"),
        ("timeout", "Time budget exceeded"),
        ("timed out", "Time budget exceeded"),
        ("deadline", "Time budget exceeded"),
        ("DNS", "DNS resolution or policy failure"),
        ("Unsafe", "Address policy rejected"),
        ("HTTP", "Invalid HTTP response"),
    ]:
        if token in message:
            return text
    return "Connection or destination policy failure"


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
    outcome is reported as evidence; this helper never raises, so a failed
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


def assess(url: str, allow_local: bool = False) -> dict:
    """Follow up to four same-host redirects. Never probe an unsolicited scheme.

    Args:
        url: Authorized target URL.
        allow_local: Explicit opt-in for loopback targets (``localhost``,
            ``127.0.0.0/8``, ``::1``). When true and *url* is a loopback
            target, the assessment uses the strict local policy: loopback-only
            resolution, any explicit port, and a same-origin redirect rule
            (scheme, host and port must not change). Public targets keep the
            public policy either way. This flag is never inferred and never
            widens validation for non-loopback destinations.
    """
    local_mode = bool(allow_local and is_loopback_url(url))
    current = initial = target(url, allow_local=allow_local)
    started = datetime.now(UTC).isoformat()
    seen = set()
    chain: list[dict] = []
    rows = []
    problem = ""
    deadline = time.monotonic() + 20

    def add(
        name,
        evidence,
        fix="",
        severity="Informational",
        state="pass",
        confidence="high",
    ):
        rows.append(
            dict(
                id=name.lower().replace(" ", "-")
                + (str(hop) if name == "Verified TLS" else ""),
                name=name,
                category=CATEGORY.get(name, "Configuration"),
                confidence=confidence,
                explanation=MEANING[name],
                evidence=str(evidence)[:240],
                remediation=fix,
                severity=severity,
                state=state,
            )
        )

    for hop in range(5):
        if current in seen:
            problem = "Redirect loop"
            break
        seen.add(current)
        if hop:
            time.sleep(0.5)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            problem = "Time budget exceeded"
            break
        p = Probe(local=local_mode)
        # The probe carries the destination policy (local vs public), so the
        # allow_local flag does not need to cross this call boundary.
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
            tls = p.data["tls"]
            soon = tls["days"] < 30
            add(
                "Verified TLS",
                f"{tls['protocol']} · {tls['days']} days left · {tls['expires']}",
                "Renew and verify the new chain." if soon else "",
                "Medium" if soon else "Informational",
                "warning" if soon else "pass",
            )
        if status not in (301, 302, 303, 307, 308):
            break
        if hop == 4:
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
                # Strict same-target rule for local scans: no scheme, host or
                # port changes — a redirect cannot walk to another local port.
                problem = "Local redirect left the original origin"
                break
            if urlsplit(next_url).hostname != urlsplit(initial).hostname:
                problem = "Cross-host redirect blocked"
                break
        except ValueError:
            problem = "Unsupported or unsafe redirect"
            break
        if current.startswith("http:") and next_url.startswith("https:"):
            add("HTTPS upgrade", f"HTTP {status} to HTTPS")
        current = next_url
    final = chain[-1]["url"]
    ok = not problem and status is not None and 200 <= status < 300
    obs: dict = indicators(p.html) if ok and p.html else {}
    if not ok:
        add(
            "Availability",
            problem or f"HTTP {status}",
            "Check DNS, certificates, redirect policy and server logs. A blocked scan does not establish downtime.",
            "High" if problem.startswith("TLS") or (status or 0) >= 500 else "Medium",
            "fail",
        )
    else:
        add("Availability", f"HTTP {status} in {result['elapsed_seconds']} s")
        if final.startswith("http:"):
            if local_mode:
                # Loopback HTTP is the normal development configuration: the
                # traffic never leaves the host, so plaintext is recorded as
                # an observation, not a weakness.
                add(
                    "Transport",
                    "Loopback HTTP — traffic stays on this host",
                    "",
                    "Informational",
                    "info",
                )
            else:
                add(
                    "Transport",
                    "Final page used plaintext HTTP",
                    "Use verified HTTPS and redirect plaintext traffic.",
                    "High",
                    "fail",
                )
        for key, fix in RULES.items():
            if key == "strict-transport-security" and final.startswith("http:"):
                continue
            v = p.headers.get(key, "")
            q = quality(key, v)
            add(
                key,
                q + (" · " + v[:110] if v and key != "content-security-policy" else ""),
                fix if q != "ok" else "",
                "Informational" if q in ("ok", "review", "ambiguous") else "Low",
                "pass" if q == "ok" else "warning",
            )
        if (
            p.html is None
            or p.data.get("truncated")
            and "</head>" not in p.html.lower()
        ):
            add(
                "Page metadata",
                "HTML head unavailable, encoded or incomplete",
                "Inspect the original HTML manually.",
                "Informational",
                "info",
            )
        else:
            head = Head()
            head.feed(p.html)
            values = head.values
            for key in (
                "title",
                "description",
                "language",
                "viewport",
                "canonical",
                "robots",
            ):
                v = values.get(key, "").strip()
                valid = bool(v)
                if key == "canonical" and v:
                    try:
                        valid = target(urljoin(final, v)) == final
                    except ValueError:
                        valid = False
                    if not valid:
                        v = "Invalid or different from final URL"
                if key == "viewport":
                    valid = "width=device-width" in v.lower().replace(" ", "")
                if key == "robots":
                    v = " ".join([v, p.headers.get("x-robots-tag", "")]).strip()
                    if not v:
                        add("robots", "No explicit directives", state="info")
                        continue
                    valid = "noindex" not in v.lower() and "none" not in v.lower()
                add(
                    key,
                    v or "Missing or empty",
                    f"Check {key} against page purpose and indexing intent."
                    if not valid
                    else "",
                    "Informational" if valid or key == "robots" else "Low",
                    "pass" if valid else "warning",
                )
        # --- Additional evidence-based observations (V3 report sections) ---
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
            value = p.headers.get(key, "")
            if not value:
                add(key, "Not set", "", "Informational", "info", confidence="medium")
            else:
                state = "pass" if value.strip().lower() in good else "warning"
                add(
                    key,
                    value[:110],
                    "" if state == "pass" else fix,
                    "Informational",
                    state,
                    confidence="medium",
                )
        banner_key = next(
            (
                k
                for k in (
                    "server",
                    "x-powered-by",
                    "x-aspnet-version",
                    "x-runtime",
                )
                if p.headers.get(k)
            ),
            "",
        )
        if banner_key:
            add(
                "Server disclosure",
                f"{banner_key}: {p.headers[banner_key][:100]}",
                "Remove product and version banners if they are not required.",
                "Informational",
                "info",
                confidence="medium",
            )
        acao = p.headers.get("access-control-allow-origin", "")
        if acao:
            add(
                "Cross-origin resource sharing",
                f"Access-Control-Allow-Origin: {acao[:100]}",
                "Confirm cross-origin reads of this resource are intended.",
                "Informational",
                "info",
                confidence="medium",
            )
        raw_cookie = p.headers.get("set-cookie", "")
        if raw_cookie == "duplicate":
            add(
                "Cookies",
                "Set-Cookie sent more than once; attributes not evaluated",
                "",
                "Informational",
                "info",
                confidence="low",
            )
        elif raw_cookie:
            lowered = raw_cookie.lower()
            has_httponly = "httponly" in lowered
            same_site = re.search(r"samesite\s*=\s*([a-z]+)", lowered)
            has_secure = bool(re.search(r"(?:^|;)\s*secure\s*(?:;|$)", lowered))
            missing = []
            if not has_httponly:
                missing.append("HttpOnly")
            if same_site is None:
                missing.append("SameSite")
            if final.startswith("https:") and not has_secure:
                missing.append("Secure")
            cookie_evidence = (
                "1 cookie · HttpOnly "
                + ("yes" if has_httponly else "no")
                + " · SameSite "
                + (same_site.group(1) if same_site else "not set")
                + " · Secure "
                + ("yes" if has_secure else "no")
            )
            add(
                "Cookies",
                cookie_evidence,
                f"Set {', '.join(missing)} on this cookie." if missing else "",
                "Low" if missing else "Informational",
                "warning" if missing else "pass",
                confidence="medium",
            )
        if final.startswith("https:") and obs.get("http_sources"):
            add(
                "Mixed content",
                f"{obs['http_sources']} resource references use plain http://",
                "Serve subresources over HTTPS or upgrade them in the page.",
                "Low",
                "warning",
            )
        if p.html is not None:
            h1_count = obs.get("h1", 0)
            add(
                "Heading structure",
                f"{h1_count} level-1 heading · {obs.get('h2', 0)} level-2",
                "" if h1_count == 1 else "Use exactly one level-1 heading for the page.",
                "Informational",
                "pass" if h1_count == 1 else "info",
            )
        timing = []
        for label, data_key in (
            ("DNS", "dns_seconds"),
            ("connect", "tcp_seconds"),
            ("TLS", "tls_seconds"),
            ("first byte", "request_to_headers_seconds"),
            ("body read", "sample_seconds"),
        ):
            if data_key in p.data:
                timing.append(f"{label} {p.data[data_key]}s")
        response_meta = p.data.get("response", {})
        if response_meta.get("content-encoding"):
            timing.append(f"compression {response_meta['content-encoding']}")
        if response_meta.get("cache-control"):
            timing.append(f"Cache-Control {response_meta['cache-control'][:40]}")
        add(
            "Performance",
            " · ".join(timing)
            if timing
            else "Per-phase timings not instrumented for this response",
            "",
            "Informational",
            "info",
        )
        if deadline - time.monotonic() < 4.0:
            add(
                "Auxiliary checks",
                "robots.txt, sitemap.xml and favicon not checked — time budget",
                "",
                "Informational",
                "info",
            )
        else:
            origin = _origin_of(final)
            for row_name, suffix in (
                ("robots.txt", "/robots.txt"),
                ("Sitemap", "/sitemap.xml"),
            ):
                aux_state, aux_evidence = _aux_probe(
                    origin, suffix, deadline, allow_local
                )
                aux_fix = (
                    "Add robots.txt if crawler guidance is needed."
                    if row_name == "robots.txt"
                    and aux_state == "info"
                    and "404" in aux_evidence
                    else ""
                )
                add(row_name, aux_evidence, aux_fix, "Informational", aux_state)
            if obs.get("icons"):
                add(
                    "Favicon",
                    "Linked from the page HTML",
                    "",
                    "Informational",
                    "pass",
                )
            else:
                aux_state, aux_evidence = _aux_probe(
                    origin, "/favicon.ico", deadline, allow_local
                )
                add("Favicon", aux_evidence, "", "Informational", aux_state)
    html_available = (
        ok
        and p.html is not None
        and not (p.data.get("truncated") and "</head>" not in p.html.lower())
    )
    coverage = 100 if html_available else (50 if ok else 0)
    grade = score(rows) if html_available else None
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
    return dict(
        version="2.1",
        mode="loopback" if local_mode else "public",
        coverage=coverage,
        complete=bool(html_available and not p.data.get("truncated")),
        observations=obs,
        url=initial,
        utc=started,
        final=final,
        chain=chain,
        score=grade,
        checks=rows,
        summary={
            state: sum(r["state"] == state for r in rows)
            for state in ("pass", "fail", "warning", "info")
        },
        limitations=limitations,
    )
