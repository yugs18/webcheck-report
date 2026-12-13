"""Offline HTML file analysis for developers. Never initiates a network request."""

import argparse
import codecs
import json
from pathlib import Path

from .assessment import Head
from .evidence import indicators

LOCAL_LIMIT = 4 * 1024 * 1024


class CaptureHead(Head):
    def __init__(self):
        super().__init__()
        self.tags = 0

    def handle_starttag(self, tag, attrs):
        self.tags += 1
        super().handle_starttag(tag, attrs)


def analyze(path: Path) -> dict:
    if not path.is_file():
        raise ValueError("Choose a regular HTML file")
    with path.open("rb") as stream:
        data = stream.read(LOCAL_LIMIT + 1)
    truncated = len(data) > LOCAL_LIMIT
    sample = data[:LOCAL_LIMIT]
    encoding = "utf-8-sig"
    if sample.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        encoding = "utf-16"
    html = sample.decode(encoding, "replace")
    head = CaptureHead()
    head.feed(html)
    head.close()
    present = sorted(k for k, v in head.values.items() if v.strip())
    counts = indicators(html)
    notes = []
    if truncated:
        notes.append("Only the first 4 MiB were analyzed. Later tags may be missing.")
    if not head.tags:
        notes.append(
            "No HTML start tags detected. Save plain HTML, not a browser archive, binary file or script."
        )
    elif not present and not counts:
        notes.append(
            "HTML found but no tracked metadata or indicators. JavaScript is not executed; try saving the rendered DOM."
        )
    return {
        "origin": "Local capture · unverified",
        "truncated": truncated,
        "bytes_analyzed": len(sample),
        "start_tags": head.tags,
        "present": present,
        "indicators": counts,
        "notes": notes,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(analyze(args.file), indent=2, ensure_ascii=False))
    except (OSError, ValueError):
        parser.error("Choose a readable HTML file.")
