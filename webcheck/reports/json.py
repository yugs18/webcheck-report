"""Versioned JSON report serialization.

The document is the same report dict the other renderers consume, plus a
``tool`` block. Writing is atomic: the payload is serialized first and only
then moved into place, so a failed write never truncates an existing file.
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from webcheck import tool_version


def document(report: dict) -> dict:
    """Return the on-disk JSON document for *report*."""
    return {
        "schema": report.get("schema", "webcheck-report/1.0"),
        "tool": {"name": "WebCheck Report", "version": tool_version()},
        **report,
    }


def render_bytes(report: dict) -> str:
    """Serialize the report as indented UTF-8 JSON with trailing newline."""
    return json.dumps(document(report), indent=2, ensure_ascii=False) + "\n"


def save(report: dict, output_path: str | Path) -> None:
    """Atomically write the JSON report to *output_path* (overwrites)."""
    serialized = render_bytes(report)
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as file:
            temporary_path = Path(file.name)
            file.write(serialized)
        os.replace(temporary_path, path)
        temporary_path = None
    finally:
        if temporary_path is not None:
            try:
                temporary_path.unlink(missing_ok=True)
            except OSError:
                pass


__all__ = ["document", "render_bytes", "save"]
