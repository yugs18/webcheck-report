"""Shared data model: findings, taxonomy, scoring, and error sanitization."""

from __future__ import annotations

from dataclasses import asdict, dataclass

# Versioned JSON report schema. Bump on breaking changes to the document
# shape; additive changes keep the same schema identifier documented in the
# release notes.
REPORT_SCHEMA = "webcheck-report/1.0"

SEVERITIES = ("Critical", "High", "Medium", "Low", "Informational")

# Score starts at 95 (the displayed maximum), reserving five conceptual
# points for areas this tool deliberately does not test. Deductions are
# severity-weighted; Informational rows never deduct.
SCORE_MAX = 95
_DEDUCTION = {
    "Critical": 60,
    "High": 35,
    "Medium": 15,
    "Low": 4,
    "Informational": 0,
}

# Report section each check belongs to.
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

# What each check means (finding description).
DESCRIPTION = {
    "strict-transport-security": "HSTS tells returning browsers to require HTTPS.",
    "content-security-policy": "CSP constrains which resources the browser may load.",
    "x-content-type-options": (
        "MIME sniffing can change how a browser interprets files."
    ),
    "x-frame-options": "Framing policy limits embedding by other websites.",
    "referrer-policy": "Referrers can reveal the URL of the previous page.",
    "permissions-policy": "Browser capabilities can be restricted by policy.",
    "canonical": "Search engines use this hint to select the preferred URL.",
    "language": "Screen readers use this to choose pronunciation.",
    "title": "The title identifies the page in browser tabs and search results.",
    "description": "A useful summary can inform search snippets.",
    "viewport": "Viewport settings affect mobile page layout.",
    "robots": "Directives guide indexing; restrictions may be intentional.",
    "Availability": (
        "A response from one location is not a measure of long-term uptime."
    ),
    "Transport": "Plain HTTP does not protect traffic from modification in transit.",
    "Verified TLS": ("The chain and hostname were accepted by the worker trust store."),
    "HTTPS upgrade": "The redirect specified the encrypted scheme.",
    "Page metadata": (
        "No conclusion about missing individual tags is possible without the head."
    ),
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
    "Auxiliary checks": ("Standard configuration files probed on the same origin."),
}

# What it means for the site owner when the finding is not healthy.
IMPACT = {
    "Availability": (
        "Visitors cannot load the page while this condition persists; the "
        "scan location may also be blocked, so confirm from monitoring."
    ),
    "Transport": (
        "Content and cookies sent over plaintext HTTP can be read or "
        "modified by anyone on the network path."
    ),
    "Verified TLS": (
        "An expiring certificate soon causes browser warnings and broken "
        "trust for every visitor."
    ),
    "HTTPS upgrade": "Visitors on plaintext HTTP are not moved to the secure site.",
    "strict-transport-security": (
        "Without HSTS, a first visit over HTTP can be downgraded or "
        "intercepted before the browser learns about HTTPS."
    ),
    "content-security-policy": (
        "A weak or absent CSP leaves injected scripts fewer obstacles to "
        "executing in visitors' browsers."
    ),
    "x-content-type-options": (
        "Browsers may reinterpret served files as scripts, widening the "
        "impact of an upload or injection flaw."
    ),
    "x-frame-options": (
        "The page can be embedded in hostile frames, enabling clickjacking."
    ),
    "referrer-policy": (
        "Full URLs (which may contain identifiers) leak to third-party "
        "sites via the Referer header."
    ),
    "permissions-policy": (
        "Unused browser capabilities stay available to embedded content."
    ),
    "cross-origin-opener-policy": (
        "Cross-origin windows may keep a reference to this page, "
        "complicating isolation assumptions."
    ),
    "cross-origin-resource-policy": (
        "Other origins may read this response even if that was not intended."
    ),
    "cross-origin-embedder-policy": (
        "Cross-origin isolation features (SharedArrayBuffer) stay disabled."
    ),
    "Server disclosure": (
        "Version banners help attackers match known vulnerabilities to your stack."
    ),
    "Cross-origin resource sharing": (
        "Overly permissive CORS can let arbitrary sites read responses "
        "that should stay private."
    ),
    "Cookies": (
        "Cookies without HttpOnly/Secure/SameSite are easier to steal or "
        "send over unsafe transports."
    ),
    "title": "Poor titles hurt search results and tab recognition.",
    "description": "Search snippets may be auto-generated and unflattering.",
    "language": "Assistive technology may mispronounce the content.",
    "viewport": "The page renders poorly on phones and tablets.",
    "canonical": "Duplicate URLs may split search ranking signals.",
    "robots": "Pages may be indexed (or de-indexed) contrary to intent.",
    "Page metadata": (
        "Metadata quality could not be judged from the sampled response."
    ),
    "Mixed content": (
        "Plain-HTTP subresources can be tampered with before they reach the visitor."
    ),
    "Heading structure": (
        "Broken outlines make the page harder to navigate with assistive technology."
    ),
    "robots.txt": "Crawlers may index areas of the site you intended to keep out.",
    "Sitemap": "Search engines may discover new pages more slowly.",
    "Favicon": "The site looks unbranded in tabs and bookmarks.",
    "Performance": (
        "Slow phases observed from the scanner usually correlate with "
        "visitor-perceived latency."
    ),
    "Auxiliary checks": ("Configuration files on the origin could not be confirmed."),
}


@dataclass
class Finding:
    """One assessment finding with stable identity and full context."""

    id: str
    title: str
    category: str
    severity: str
    state: str  # pass | warning | fail | info
    confidence: str  # high | medium | low
    description: str
    evidence: str
    impact: str
    remediation: str

    def to_dict(self) -> dict:
        return asdict(self)


def make_finding(
    title: str,
    evidence: str,
    remediation: str = "",
    severity: str = "Informational",
    state: str = "pass",
    confidence: str = "high",
    suffix: str = "",
) -> Finding:
    """Build a Finding with taxonomy filled in from the shared tables."""
    return Finding(
        id=title.lower().replace(" ", "-") + suffix,
        title=title,
        category=CATEGORY.get(title, "Configuration"),
        severity=severity,
        state=state,
        confidence=confidence,
        description=DESCRIPTION.get(title, ""),
        evidence=str(evidence)[:240],
        impact=IMPACT.get(title, ""),
        remediation=remediation,
    )


def score(findings: list[dict]) -> int | None:
    """Return the 0–95 score, or ``None`` when availability did not pass."""
    if not any(f["title"] == "Availability" and f["state"] == "pass" for f in findings):
        return None
    return max(
        0,
        SCORE_MAX - sum(_DEDUCTION[f["severity"]] for f in findings),
    )


def safe_error(message: str) -> str:
    """Map raw exception text to a generic category for reports."""
    for token, text in [
        ("mismatch", "TLS hostname mismatch"),
        ("expired", "TLS certificate expired"),
        ("certificate", "TLS certificate verification failed"),
        ("UNEXPECTED_EOF", "TLS connection closed during handshake"),
        ("EOF occurred", "TLS connection closed during handshake"),
        ("handshake operation timed out", "TLS handshake timed out"),
        ("handshake timed out", "TLS handshake timed out"),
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


__all__ = [
    "CATEGORY",
    "DESCRIPTION",
    "IMPACT",
    "REPORT_SCHEMA",
    "SCORE_MAX",
    "SEVERITIES",
    "Finding",
    "make_finding",
    "safe_error",
    "score",
]
