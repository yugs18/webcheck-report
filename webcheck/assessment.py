"""Evidence-based, single-page assessment for authorized URLs."""

import re
import time
from datetime import UTC, datetime
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

from .evidence import indicators
from .http_client import check_url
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


def assess(url: str) -> dict:
    """Follow up to four same-host redirects. Never probe an unsolicited scheme."""
    current = initial = target(url)
    started = datetime.now(UTC).isoformat()
    seen = set()
    chain: list[dict] = []
    rows = []
    problem = ""
    deadline = time.monotonic() + 20

    def add(name, evidence, fix="", severity="Informational", state="pass"):
        rows.append(
            dict(
                id=name.lower().replace(" ", "-")
                + (str(hop) if name == "Verified TLS" else ""),
                name=name,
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
        p = Probe()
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
            next_url = target(urljoin(current, location))
            if current.startswith("https:") and next_url.startswith("http:"):
                problem = "HTTPS downgrade blocked"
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
    html_available = (
        ok
        and p.html is not None
        and not (p.data.get("truncated") and "</head>" not in p.html.lower())
    )
    coverage = 100 if html_available else (50 if ok else 0)
    grade = score(rows) if html_available else None
    return dict(
        version="2.0",
        coverage=coverage,
        complete=bool(html_available and not p.data.get("truncated")),
        observations=indicators(p.html) if ok and p.html else {},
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
        limitations="Authorized single URL, observed scheme and same-host redirects only. Header heuristics and first 128 KiB of static UTF-8 HTML; no browser, crawl or exploit tests. Not a security certification.",
    )
