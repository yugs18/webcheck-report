"""HTML head metadata, structure indicators, and page-configuration findings."""

from __future__ import annotations

from collections import Counter
from html.parser import HTMLParser
from urllib.parse import urljoin

from ..models import Finding, make_finding
from ..network import target


class Head(HTMLParser):
    """Extract head metadata (stops at </head> or <body>)."""

    def __init__(self):
        super().__init__()
        self.values: dict[str, str] = {}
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


class Indicators(HTMLParser):
    """Count structural signals from the sampled document. No fetching."""

    def __init__(self):
        super().__init__()
        self.counts: Counter[str] = Counter()

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        c = self.counts
        if tag in ("h1", "main", "nav", "header", "footer", "h2"):
            c[tag] += 1
        if tag == "img":
            c["images"] += 1
            c["missing_alt"] += int("alt" not in a)
            c["dimensions"] += int(bool(a.get("height") and a.get("width")))
            c["lazy"] += int(a.get("loading") == "lazy")
        if tag == "meta":
            key = (a.get("property") or a.get("name") or "").lower()
            if key.startswith("og:"):
                c["open_graph"] += 1
            if key.startswith("twitter:"):
                c["social_card"] += 1
        if tag == "link" and "icon" in (a.get("rel") or "").lower().split():
            c["icons"] += 1
        if (
            tag == "script"
            and a.get("src")
            and "async" not in a
            and "defer" not in a
            and a.get("type") != "module"
        ):
            c["synchronous_scripts"] += 1
        if (a.get("src") or "").lower().startswith("http:"):
            c["http_sources"] += 1


def indicators(html: str) -> dict:
    parser = Indicators()
    parser.feed(html)
    parser.close()
    return dict(parser.counts)


def html_rows(
    html: str | None,
    truncated: bool,
    headers: dict[str, str],
    final_url: str,
    observations: dict,
    local_mode: bool,
) -> list[Finding]:
    """Metadata, mixed-content and heading findings for the final page."""
    rows: list[Finding] = []
    head_available = not (html is None or (truncated and "</head>" not in html.lower()))
    if not head_available:
        rows.append(
            make_finding(
                "Page metadata",
                "HTML head unavailable, encoded or incomplete",
                "Inspect the original HTML manually.",
                severity="Informational",
                state="info",
            )
        )
        return rows

    head = Head()
    head.feed(html or "")
    values = head.values
    for key in ("title", "description", "language", "viewport", "canonical", "robots"):
        v = values.get(key, "").strip()
        valid = bool(v)
        if key == "canonical" and v:
            try:
                valid = (
                    target(urljoin(final_url, v), allow_local=local_mode) == final_url
                )
            except ValueError:
                valid = False
            if not valid:
                v = "Invalid or different from final URL"
        if key == "viewport":
            valid = "width=device-width" in v.lower().replace(" ", "")
        if key == "robots":
            v = " ".join([v, headers.get("x-robots-tag", "")]).strip()
            if not v:
                rows.append(
                    make_finding("robots", "No explicit directives", state="info")
                )
                continue
            valid = "noindex" not in v.lower() and "none" not in v.lower()
        rows.append(
            make_finding(
                key,
                v or "Missing or empty",
                f"Check {key} against page purpose and indexing intent."
                if not valid
                else "",
                severity=("Informational" if valid or key == "robots" else "Low"),
                state="pass" if valid else "warning",
            )
        )

    if final_url.startswith("https:") and observations.get("http_sources"):
        rows.append(
            make_finding(
                "Mixed content",
                f"{observations['http_sources']} resource references use plain http://",
                "Serve subresources over HTTPS or upgrade them in the page.",
                severity="Low",
                state="warning",
            )
        )

    h1_count = observations.get("h1", 0)
    rows.append(
        make_finding(
            "Heading structure",
            f"{h1_count} level-1 heading · {observations.get('h2', 0)} level-2",
            "" if h1_count == 1 else "Use exactly one level-1 heading for the page.",
            severity="Informational",
            state="pass" if h1_count == 1 else "info",
        )
    )
    return rows
