"""User-facing ``webcheck`` command: ``scan`` and ``serve`` subcommands.

The legacy single-check CLI (``python -m webcheck URL …``) is preserved
untouched and dispatched from here, so existing scripts keep working.

* ``webcheck scan URL`` — full assessment (same engine as the dashboard)
  with ``--format text|json|pdf|csv|html`` and explicit ``--allow-local``
  for loopback development servers.
* ``webcheck serve`` — run the local dashboard on ``http://127.0.0.1:8765``
  (loopback by default, local mode enabled automatically when no secret is
  configured).
"""

import argparse
import csv
import os
import secrets
import sys
from datetime import UTC, datetime
from pathlib import Path

EXIT_OK = 0
EXIT_FAILURE = 1
EXIT_USAGE = 2

_OVERVIEW = """\
WebCheck — authorized website assessment

Usage:
  webcheck scan URL [--format text|json|pdf|csv|html] [--output PATH] [--allow-local]
  webcheck serve [--host 127.0.0.1] [--port 8765]
  webcheck URL [--output PATH] [--except-status CODE] [--allow-local]   (legacy check)

Only assess websites you own or have explicit permission to assess.
Loopback targets (127.0.0.0/8, ::1, localhost) require --allow-local.
"""


def _overview() -> int:
    print(_OVERVIEW, end="")
    return EXIT_OK


def _resolve_output(output: str | None, default_name: str) -> Path:
    """Map --output to a fresh file path; refuse to overwrite evidence."""
    if output is None:
        path = Path("reports") / default_name
    else:
        path = Path(output)
        if path.is_dir() or output.endswith(("/", os.sep)):
            path = path / default_name
    if path.exists():
        raise FileExistsError(str(path))
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def _write_bytes(path: Path, data: bytes) -> None:
    with path.open("xb") as handle:
        handle.write(data)


def _write_text(path: Path, text: str) -> None:
    with path.open("x", encoding="utf-8") as handle:
        handle.write(text)


def scan_main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="webcheck scan",
        description="Assess an authorized URL with the full WebCheck engine.",
    )
    parser.add_argument("url", help="HTTP or HTTPS URL to assess")
    parser.add_argument(
        "--format",
        choices=("text", "json", "pdf", "csv", "html"),
        default="text",
        help="Report format (default: text summary on stdout)",
    )
    parser.add_argument(
        "--output",
        help="Output file or directory (default: reports/ with a timestamped name)",
    )
    parser.add_argument(
        "--allow-local",
        action="store_true",
        help="Permit loopback targets (localhost, 127.0.0.0/8, ::1) on this machine",
    )
    args = parser.parse_args(argv)

    from webcheck.local_target import is_loopback_url
    from webcheck.probe import target
    from webcheck.url_validator import validate_url

    if not validate_url(args.url):
        print("Error: invalid HTTP/HTTPS URL.", file=sys.stderr)
        return EXIT_USAGE
    if is_loopback_url(args.url) and not args.allow_local:
        print(
            "Error: loopback targets require --allow-local "
            "(only localhost, 127.0.0.0/8 and ::1 are ever accepted).",
            file=sys.stderr,
        )
        return EXIT_USAGE
    try:
        target(args.url, allow_local=args.allow_local)
    except ValueError as error:
        print(f"Error: {error}.", file=sys.stderr)
        return EXIT_USAGE

    from webcheck.supervisor import run

    try:
        report = run(args.url, allow_local=args.allow_local)
    except (OSError, ValueError) as error:
        print(f"Error: assessment failed: {error}", file=sys.stderr)
        return EXIT_FAILURE
    except Exception as error:  # subprocess/JSON failures from the child
        print(f"Error: assessment child failed: {type(error).__name__}", file=sys.stderr)
        return EXIT_FAILURE

    available = any(
        row["name"] == "Availability" and row["state"] == "pass"
        for row in report.get("checks", [])
    )

    if args.format == "text":
        _print_text(report)
        return EXIT_OK if available else EXIT_FAILURE

    stamp = datetime.now(UTC).strftime("%Y-%m-%dT%H%M%SZ")
    stem = f"scan-{stamp}"
    try:
        if args.format == "json":
            from webcheck.report import save_report

            path = _resolve_output(args.output, f"{stem}.json")
            save_report(report, path)
        elif args.format == "pdf":
            from webcheck.pdf import render

            path = _resolve_output(args.output, f"{stem}.pdf")
            _write_bytes(path, render(report))
        elif args.format == "csv":
            path = _resolve_output(args.output, f"{stem}.csv")
            _write_csv(path, report)
        else:
            from webcheck.htmlreport import render as render_html

            path = _resolve_output(args.output, f"{stem}.html")
            _write_text(path, render_html(report))
    except FileExistsError as error:
        print(
            f"Error: {error} already exists; choose a fresh --output path.",
            file=sys.stderr,
        )
        return EXIT_FAILURE
    except (OSError, TypeError, ValueError) as error:
        print(f"Error saving report: {error}", file=sys.stderr)
        return EXIT_FAILURE

    print(f"Report saved to: {path}", file=sys.stderr)
    return EXIT_OK if available else EXIT_FAILURE


def _print_text(report: dict) -> None:
    score = report.get("score")
    print(f"URL: {report.get('url')}")
    print(f"Final: {report.get('final')}")
    print(f"Assessed: {report.get('utc')} · method v{report.get('version')}")
    print(f"Score: {score if score is not None else 'Unrated'} / 95")
    summary = report.get("summary", {})
    print(
        "Checks: "
        + " · ".join(f"{count} {state}" for state, count in summary.items())
    )
    print()
    for row in report.get("checks", []):
        marker = {"pass": "OK", "warning": "!", "fail": "X", "info": "-"}.get(
            row["state"], "?"
        )
        print(f"[{marker}] {row['name']} ({row['severity']})")
        print(f"      {row['evidence']}")
        if row.get("remediation"):
            print(f"      Action: {row['remediation']}")
    print()
    print(f"Limitations: {report.get('limitations')}")


def _write_csv(path: Path, report: dict) -> None:
    # Same columns and spreadsheet-injection guard as the dashboard export.
    keys = ["name", "state", "severity", "evidence", "remediation"]
    with path.open("x", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(keys)
        for row in report.get("checks", []):
            writer.writerow(["'" + str(row.get(key, "")) for key in keys])


def serve_main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="webcheck serve",
        description="Run the local WebCheck dashboard (loopback by default).",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Bind address (default: 127.0.0.1 — keep loopback unless you know why not)",
    )
    parser.add_argument(
        "--port", type=int, default=8765, help="Port (default: 8765)"
    )
    args = parser.parse_args(argv)

    if not 1 <= args.port <= 65535:
        parser.error("port must be between 1 and 65535")

    if os.getenv("WEBCHECK_LOCAL") is None and len(os.getenv("WEBCHECK_SECRET", "")) < 50:
        os.environ["WEBCHECK_LOCAL"] = "1"
        print(
            "Local mode enabled (WEBCHECK_LOCAL=1): SQLite database, loopback "
            "hosts allowed, development cookie settings."
        )

    if os.getenv("WEBCHECK_LOCAL") == "1" and not os.getenv("WEBCHECK_SECRET"):
        key = Path(__file__).resolve().parent.parent / ".dev-key"
        if not key.exists():
            original = os.umask(0o077)
            try:
                with key.open("x") as handle:
                    handle.write(secrets.token_urlsafe(64))
            finally:
                os.umask(original)
            print(f"Created private development key at {key.name} (ignored by Git).")

    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "agency.settings")

    loopback = args.host in ("127.0.0.1", "localhost", "::1")
    if not loopback:
        print(
            f"WARNING: binding to {args.host} — the dashboard serves plain "
            "HTTP with development settings. Do not expose it.",
            file=sys.stderr,
        )

    import django
    from django.core.management import call_command

    django.setup()
    print(f"WebCheck dashboard: http://{args.host}:{args.port}/  (Ctrl+C to stop)")
    try:
        call_command("runserver", f"{args.host}:{args.port}", use_reloader=False)
    except KeyboardInterrupt:
        print("\nStopped.")
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    """Entry point for the ``webcheck`` console command."""
    if argv is None:
        argv = sys.argv[1:]
    else:
        argv = list(argv)
    if argv[:1] == ["scan"]:
        return scan_main(argv[1:])
    if argv[:1] == ["serve"]:
        return serve_main(argv[1:])
    if argv[:1] in (["-h"], ["--help"]):
        return _overview()
    if argv[:1] in (["--version"], ["-V"]):
        from importlib.metadata import PackageNotFoundError, version

        try:
            current = version("webcheck-report")
        except PackageNotFoundError:
            current = "unknown (source tree)"
        print(f"webcheck {current}")
        return EXIT_OK
    if not argv:
        print(_OVERVIEW, end="", file=sys.stderr)
        return EXIT_USAGE

    # Legacy single-check CLI reads sys.argv; align it when called with an
    # explicit argv (tests, embedding).
    if argv != sys.argv[1:]:
        previous = sys.argv
        sys.argv = ["webcheck", *argv]
        try:
            from webcheck.__main__ import main as legacy_main

            return legacy_main()
        finally:
            sys.argv = previous
    from webcheck.__main__ import main as legacy_main

    return legacy_main()


if __name__ == "__main__":
    raise SystemExit(main())
