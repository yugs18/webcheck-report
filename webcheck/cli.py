"""The WebCheck command-line interface.

The CLI is the whole product: validate a URL, run the assessment, save a
report, print a short summary. stdout carries only the final summary;
progress goes to stderr so output stays pipe-friendly.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

from . import tool_version
from .models import SEVERITIES
from .reports import FORMATS, extension, write
from .scanner import ASSESSMENT_DEADLINE_SECONDS, assess

EXIT_OK = 0
EXIT_FAILURE = 1
EXIT_USAGE = 2

DEFAULT_TIMEOUT = ASSESSMENT_DEADLINE_SECONDS

_OVERVIEW = """\
WebCheck Report — authorized website assessment

Usage:
  webcheck scan URL [--format html|json|pdf|sarif] [--output PATH]
                     [--allow-local] [--timeout SECONDS]
  webcheck --help
  webcheck --version

Only assess websites you own or have explicit permission to assess.
Loopback targets (127.0.0.0/8, ::1, localhost) require --allow-local.
"""


def _slug(url: str) -> str:
    """Filesystem-safe slug for the target host (port appended when custom)."""
    parts = urlsplit(url)
    host = (parts.hostname or "site").strip("[]").replace(":", "-")
    try:
        port = parts.port
    except ValueError:
        port = None
    default = 443 if parts.scheme == "https" else 80
    if port is not None and port != default:
        host = f"{host}-{port}"
    return re.sub(r"[^a-zA-Z0-9.-]", "_", host)[:80] or "site"


def _progress(message: str) -> None:
    print(f"  → {message}", file=sys.stderr)


def _summary_lines(report: dict) -> list[str]:
    """Build the human summary from real report data only."""
    findings = report.get("findings", [])
    availability = next((f for f in findings if f["title"] == "Availability"), None)
    available = bool(availability and availability["state"] == "pass")

    tls_rows = [f for f in findings if f["category"] == "TLS"]
    tls_fail = any(f["state"] == "fail" for f in tls_rows)
    tls_warn = any(f["state"] == "warning" for f in tls_rows)
    if tls_fail:
        https_line = "FAIL (see TLS findings)"
    elif tls_warn:
        https_line = "WARN (certificate expiring soon)"
    elif any(f["title"] == "Verified TLS" for f in tls_rows):
        https_line = "PASS"
    elif (
        not available
        and availability is not None
        and availability["evidence"].startswith("TLS")
    ):
        # The scheme is HTTPS but the handshake never completed: that is a
        # failed HTTPS assessment, not an absent one.
        https_line = f"FAIL ({availability['evidence']})"
    elif report.get("final", "").startswith("http:"):
        https_line = "n/a (plain HTTP)"
    else:
        https_line = "n/a (no TLS on this target)"

    transport = next((f for f in findings if f["title"] == "Transport"), None)
    if transport is not None and transport["state"] == "fail":
        https_line = "FAIL (plaintext HTTP)"

    counts = {sev: sum(f["severity"] == sev for f in findings) for sev in SEVERITIES}
    score = report.get("score")

    if available:
        status_line = "Assessment completed"
    elif availability is not None and availability["evidence"].startswith("HTTP "):
        # The server answered; the assessment could not proceed. Saying
        # "unavailable" here would be false — the target is reachable.
        status_line = (
            f"Assessment completed — target answered {availability['evidence']}"
        )
    else:
        status_line = "Assessment completed — target unavailable"

    lines = [
        "WebCheck Report",
        "---------------",
        "",
        f"Target: {report.get('url')}",
        status_line,
        "",
        f"Availability: {'PASS' if available else 'FAIL'}"
        + (f" — {availability['evidence']}" if availability else ""),
        f"HTTPS: {https_line}",
        "",
        "Security findings:",
    ]
    for sev in SEVERITIES:
        lines.append(f"  {sev + ':':<15}{counts[sev]}")
    lines += [
        "",
        f"Overall assessment: {f'{score}/95' if score is not None else 'Unrated'}",
    ]
    return lines


def scan_main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="webcheck scan",
        description="Assess an authorized URL and save a detailed report.",
    )
    parser.add_argument("url", help="HTTP or HTTPS URL to assess")
    parser.add_argument(
        "--format",
        choices=FORMATS,
        default="html",
        help="Report format (default: html)",
    )
    parser.add_argument(
        "--output",
        metavar="PATH",
        help="Report file path (default: reports/<host>-report.<ext>)",
    )
    parser.add_argument(
        "--allow-local",
        action="store_true",
        help="Permit loopback targets (localhost, 127.0.0.0/8, ::1) on this machine",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        metavar="SECONDS",
        help=f"Overall assessment budget in seconds (default: {DEFAULT_TIMEOUT:g})",
    )
    args = parser.parse_args(argv)

    from .network import is_loopback_url, target, validate_url

    if not validate_url(args.url):
        print(
            "Error: that does not look like an http:// or https:// URL.",
            file=sys.stderr,
        )
        return EXIT_USAGE
    if is_loopback_url(args.url) and not args.allow_local:
        print(
            "Error: loopback targets require --allow-local (only localhost, "
            "127.0.0.0/8 and ::1 are ever accepted).",
            file=sys.stderr,
        )
        return EXIT_USAGE
    if not (5 <= args.timeout <= 120):
        print("Error: --timeout must be between 5 and 120 seconds.", file=sys.stderr)
        return EXIT_USAGE
    try:
        target(args.url, allow_local=args.allow_local)
    except ValueError as error:
        print(f"Error: {error}.", file=sys.stderr)
        return EXIT_USAGE

    try:
        report = assess(
            args.url,
            allow_local=args.allow_local,
            progress=_progress,
            timeout=args.timeout,
        )
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return EXIT_FAILURE
    except ValueError as error:
        print(f"Error: {error}.", file=sys.stderr)
        return EXIT_USAGE
    except OSError as error:
        print(f"Error: assessment failed: {error}", file=sys.stderr)
        return EXIT_FAILURE

    fmt = args.format
    if args.output:
        destination = Path(args.output)
    else:
        destination = Path("reports") / f"{_slug(args.url)}-report{extension(fmt)}"

    try:
        write(fmt, report, destination)
    except OSError as error:
        print(f"Error: could not write report: {error}", file=sys.stderr)
        return EXIT_FAILURE

    for line in _summary_lines(report):
        print(line)
    print()
    print("Report saved:")
    print(f"./{destination}" if not destination.is_absolute() else destination)
    print()

    available = any(
        f["title"] == "Availability" and f["state"] == "pass"
        for f in report["findings"]
    )
    if available:
        print("Assessment completed successfully.")
        return EXIT_OK
    availability = next(
        (f for f in report["findings"] if f["title"] == "Availability"), None
    )
    if availability is not None and availability["evidence"].startswith("HTTP "):
        # The target answered; calling it "not available" would be false.
        print(
            "Assessment finished; target answered "
            f"{availability['evidence']} — assessment incomplete."
        )
    else:
        print("Assessment finished, but the target was not available.")
    return EXIT_FAILURE


def main(argv: list[str] | None = None) -> int:
    """Entry point for the ``webcheck`` console command."""
    if argv is None:
        argv = sys.argv[1:]
    else:
        argv = list(argv)

    if argv[:1] in (["-h"], ["--help"]):
        print(_OVERVIEW, end="")
        return EXIT_OK
    if not argv:
        print(_OVERVIEW, end="", file=sys.stderr)
        return EXIT_USAGE
    if argv[:1] in (["--version"], ["-V"]):
        print(f"webcheck {tool_version()}")
        return EXIT_OK
    if argv[:1] == ["scan"]:
        return scan_main(argv[1:])
    print(
        f"webcheck: unrecognized arguments: {' '.join(argv)}\n"
        "Run 'webcheck --help' for usage.",
        file=sys.stderr,
    )
    return EXIT_USAGE


if __name__ == "__main__":
    raise SystemExit(main())
