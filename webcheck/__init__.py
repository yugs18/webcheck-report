"""WebCheck Report — authorized single-page website assessment CLI."""

from importlib.metadata import PackageNotFoundError, version


def tool_version() -> str:
    """Installed package version (falls back for source-tree runs)."""
    try:
        return version("webcheck-report")
    except PackageNotFoundError:  # pragma: no cover - source tree without install
        return "0+unknown"


__all__ = ["tool_version"]
