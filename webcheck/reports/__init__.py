"""Report renderers: one report dict, three output formats."""

from __future__ import annotations

from pathlib import Path

from .html import render as render_html
from .json import render_bytes as render_json
from .pdf import render as render_pdf

FORMATS = ("html", "json", "pdf")

_EXTENSIONS = {"html": ".html", "json": ".json", "pdf": ".pdf"}


def render(fmt: str, report: dict) -> bytes:
    """Render *report* in *fmt* (html | json | pdf) as bytes."""
    if fmt == "html":
        return render_html(report).encode("utf-8")
    if fmt == "json":
        return render_json(report).encode("utf-8")
    if fmt == "pdf":
        return render_pdf(report)
    raise ValueError(f"Unknown report format: {fmt}")


def write(fmt: str, report: dict, path: str | Path) -> Path:
    """Render *report* and write it to *path* (existing files are replaced)."""
    data = render(fmt, report)
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("wb") as handle:
        handle.write(data)
    return destination


def extension(fmt: str) -> str:
    return _EXTENSIONS[fmt]


__all__ = ["FORMATS", "extension", "render", "write"]
