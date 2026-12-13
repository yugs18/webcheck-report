"""Evidence from the single bounded document. Nothing here fetches resources."""

from collections import Counter
from html.parser import HTMLParser


class Indicators(HTMLParser):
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


def compare(previous: dict, current: dict) -> dict:
    if previous["url"] != current["url"]:
        raise ValueError("Different sites")
    compatible = previous.get("version") == current.get("version") and previous.get(
        "coverage"
    ) == current.get("coverage")

    def index(report):
        return {r.get("id", r["name"]): r for r in report["checks"]}

    left, right = index(previous), index(current)
    changes = []
    for key in sorted(left.keys() | right.keys()):
        old = left.get(key, {})
        new = right.get(key, {})
        a, b = old.get("state"), new.get("state")
        bad = ("warning", "fail")
        if a not in bad and b not in bad:
            continue
        if not compatible or a in (None, "info"):
            state = "Inconclusive"
        elif b in ("info", None):
            state = "No longer assessable"
        elif b == "pass":
            state = "Resolved"
        elif a == "pass":
            state = "Newly observed"
        else:
            state = "Persistent"
        changes.append(
            {
                "name": (new or old)["name"],
                "state": state,
                "before": old.get("evidence"),
                "after": new.get("evidence"),
            }
        )
    return {
        "changes": changes,
        "delta": current["score"] - previous["score"]
        if compatible and None not in (previous["score"], current["score"])
        else None,
    }
