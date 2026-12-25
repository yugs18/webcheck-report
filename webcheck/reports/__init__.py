"""Report renderers: one report dict, three output formats."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from .html import render as render_html
from .json import render_bytes as render_json
from .pdf import render as render_pdf
from .sarif import render_bytes as render_sarif

FORMATS = ("html", "json", "pdf", "sarif")

_EXTENSIONS = {
    "html": ".html",
    "json": ".json",
    "pdf": ".pdf",
    "sarif": ".sarif",
}


def render(fmt: str, report: dict) -> bytes:
    """Render *report* in *fmt* (html | json | pdf) as bytes."""
    if fmt == "html":
        return render_html(report).encode("utf-8")
    if fmt == "json":
        return render_json(report).encode("utf-8")
    if fmt == "pdf":
        return render_pdf(report)
    if fmt == "sarif":
        return render_sarif(report).encode("utf-8")
    raise ValueError(f"Unknown report format: {fmt}")


def write(fmt: str, report: dict, path: str | Path) -> Path:
    """Render *report* and write it to *path* (existing files are replaced)."""
    data = render(fmt, report)
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=destination.parent,
            prefix=f".{destination.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            temporary_path = Path(handle.name)
            handle.write(data)
        os.replace(temporary_path, destination)
        temporary_path = None
    finally:
        if temporary_path is not None:
            try:
                temporary_path.unlink(missing_ok=True)
            except OSError:
                pass
    return destination


def extension(fmt: str) -> str:
    return _EXTENSIONS[fmt]


__all__ = ["FORMATS", "extension", "render", "write"]
