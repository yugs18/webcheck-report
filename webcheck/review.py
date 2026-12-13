"""Opt-in supervised full report CLI (Linux)."""

import argparse
import os
import subprocess
from pathlib import Path

from .pdf import render
from .report import save_report
from .supervisor import run


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url")
    parser.add_argument("--output", default="reports/review")
    args = parser.parse_args()
    original = os.umask(0o077)
    try:
        if any(Path(args.output + ext).exists() for ext in (".json", ".pdf")):
            raise FileExistsError
        report = run(args.url)
        pdf = render(report)
        save_report(report, args.output + ".json")
        with Path(args.output + ".pdf").open("xb") as file:
            file.write(pdf)
    except (ValueError, OSError, subprocess.SubprocessError):
        parser.exit(
            1,
            "Review failed: check URL, time limit and output permissions. Use a fresh report prefix.\n",
        )
    finally:
        os.umask(original)
    return int(
        not any(
            row["name"] == "Availability" and row["state"] == "pass"
            for row in report["checks"]
        )
    )


if __name__ == "__main__":
    raise SystemExit(main())
