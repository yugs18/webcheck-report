"""CLI tests: commands, formats, defaults, exit codes, output contract.

stdout carries only the final summary; progress goes to stderr.
"""

import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, HTTPServer
from io import StringIO
from pathlib import Path
from threading import Thread
from unittest.mock import patch

from webcheck.cli import main

PAGE = (
    b'<html lang="en"><head><title>Scan target</title>'
    b'<meta name="description" content="cli">'
    b"</head><body><main><h1>Scan</h1></main></body></html>"
)


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.split("?", 1)[0] == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(PAGE)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format, *args):
        pass


class LocalServer:
    def __enter__(self):
        self.server = HTTPServer(("127.0.0.1", 0), _Handler)
        self.port = self.server.server_address[1]
        self.thread = Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()


def run_cli(*args):
    return subprocess.run(
        [sys.executable, "-m", "webcheck", *args],
        capture_output=True,
        text=True,
        timeout=60,
    )


def run_main(*argv):
    out, err = StringIO(), StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


class Basics(unittest.TestCase):
    def test_help_lists_commands(self):
        code, out, err = run_main("--help")
        self.assertEqual(code, 0)
        self.assertIn("webcheck scan", out)
        self.assertIn("--allow-local", out)
        self.assertEqual(err, "")

    def test_version_flag(self):
        code, out, err = run_main("--version")
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("webcheck "), out)
        self.assertEqual(err, "")

    def test_no_arguments_is_usage_error(self):
        code, out, err = run_main()
        self.assertEqual(code, 2)
        self.assertIn("Usage", err)

    def test_unknown_command_is_usage_error(self):
        code, out, err = run_main("frobnicate")
        self.assertEqual(code, 2)
        self.assertIn("unrecognized", err)

    def test_module_entry_point_help(self):
        result = run_cli("--help")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("webcheck scan", result.stdout)

    def test_module_entry_point_version(self):
        result = run_cli("--version")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(result.stdout.startswith("webcheck "))

    def test_console_script_if_installed(self):
        script = Path(sys.executable).with_name("webcheck")
        if not script.exists():
            self.skipTest("console script not installed in this interpreter")
        result = subprocess.run(
            [str(script), "--version"], capture_output=True, text=True, timeout=30
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(result.stdout.startswith("webcheck "))


class ScanUsage(unittest.TestCase):
    def test_invalid_url_exits_two(self):
        code, out, err = run_main("scan", "example.com")
        self.assertEqual(code, 2)
        self.assertIn("http", err.lower())

    def test_loopback_requires_allow_local(self):
        code, out, err = run_main("scan", "http://127.0.0.1:9/")
        self.assertEqual(code, 2)
        self.assertIn("--allow-local", err)

    def test_private_ip_rejected_even_with_flag(self):
        code, out, err = run_main("scan", "http://192.168.1.1/", "--allow-local")
        self.assertEqual(code, 2)
        self.assertIn("Error", err)

    def test_metadata_ip_rejected(self):
        code, out, err = run_main(
            "scan", "http://169.254.169.254/latest/meta-data/", "--allow-local"
        )
        self.assertEqual(code, 2)

    def test_nonstandard_public_port_rejected(self):
        code, out, err = run_main("scan", "http://example.test:8080/", "--allow-local")
        self.assertEqual(code, 2)

    def test_timeout_bounds_enforced(self):
        with LocalServer() as server:
            url = f"http://127.0.0.1:{server.port}/"
            code, _out, err = run_main("scan", url, "--allow-local", "--timeout", "2")
            self.assertEqual(code, 2)
            self.assertIn("timeout", err.lower())
            code, _out, err = run_main("scan", url, "--allow-local", "--timeout", "500")
            self.assertEqual(code, 2)

    def test_bad_format_rejected_by_argparse(self):
        with self.assertRaises(SystemExit) as caught:
            run_main("scan", "http://127.0.0.1:9/", "--format", "csv")
        self.assertEqual(caught.exception.code, 2)


class ScanOutputs(unittest.TestCase):
    def test_default_html_report_and_summary(self):
        with LocalServer() as server, tempfile.TemporaryDirectory() as tmp:
            previous = Path.cwd()
            import os

            os.chdir(tmp)
            try:
                code, out, err = run_main(
                    "scan", f"http://127.0.0.1:{server.port}/", "--allow-local"
                )
            finally:
                os.chdir(previous)
            files = list(Path(tmp, "reports").glob("*.html"))
        self.assertEqual(code, 0, err)
        self.assertEqual(len(files), 1, files)
        # Summary contract (stdout) and progress (stderr).
        self.assertIn("WebCheck Report", out)
        self.assertIn("Availability: PASS", out)
        self.assertIn("Security findings:", out)
        self.assertIn("Critical:", out)
        self.assertIn("Informational:", out)
        self.assertIn("Overall assessment:", out)
        self.assertIn("Report saved:", out)
        self.assertIn("Assessment completed successfully.", out)
        self.assertIn("→", err)

    def test_json_export(self):
        with LocalServer() as server, tempfile.TemporaryDirectory() as tmp:
            output = str(Path(tmp) / "report.json")
            code, _out, err = run_main(
                "scan",
                f"http://127.0.0.1:{server.port}/",
                "--allow-local",
                "--format",
                "json",
                "--output",
                output,
            )
            doc = json.loads(Path(output).read_text(encoding="utf-8"))
        self.assertEqual(code, 0, err)
        self.assertEqual(doc["schema"], "webcheck-report/1.0")
        self.assertTrue(doc["findings"])
        self.assertIn("score", doc)

    def test_pdf_export(self):
        with LocalServer() as server, tempfile.TemporaryDirectory() as tmp:
            output = str(Path(tmp) / "report.pdf")
            code, _out, err = run_main(
                "scan",
                f"http://127.0.0.1:{server.port}/",
                "--allow-local",
                "--format",
                "pdf",
                "--output",
                output,
            )
            data = Path(output).read_bytes()
        self.assertEqual(code, 0, err)
        self.assertTrue(data.startswith(b"%PDF"), data[:8])

    def test_output_path_is_respected(self):
        with LocalServer() as server, tempfile.TemporaryDirectory() as tmp:
            output = str(Path(tmp) / "custom-name.html")
            code, _out, err = run_main(
                "scan",
                f"http://127.0.0.1:{server.port}/",
                "--allow-local",
                "--output",
                output,
            )
            self.assertTrue(Path(output).exists())
        self.assertEqual(code, 0, err)

    def test_existing_report_is_overwritten(self):
        with LocalServer() as server, tempfile.TemporaryDirectory() as tmp:
            output = str(Path(tmp) / "report.json")
            first = run_main(
                "scan",
                f"http://127.0.0.1:{server.port}/",
                "--allow-local",
                "--format",
                "json",
                "--output",
                output,
            )
            second = run_main(
                "scan",
                f"http://127.0.0.1:{server.port}/",
                "--allow-local",
                "--format",
                "json",
                "--output",
                output,
            )
        self.assertEqual(first[0], 0, first[2])
        self.assertEqual(second[0], 0, second[2])

    def test_unavailable_target_exits_one_but_writes_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = str(Path(tmp) / "down.json")
            code, out, err = run_main(
                "scan",
                "http://127.0.0.1:9/",
                "--allow-local",
                "--format",
                "json",
                "--output",
                output,
            )
            doc = json.loads(Path(output).read_text(encoding="utf-8"))
        self.assertEqual(code, 1)
        self.assertIn("target unavailable", out)
        self.assertIsNone(doc["score"])
        availability = next(f for f in doc["findings"] if f["title"] == "Availability")
        self.assertEqual(availability["state"], "fail")

    def test_write_failure_exits_one(self):
        with LocalServer() as server:
            with tempfile.TemporaryDirectory() as tmp:
                blocker = Path(tmp) / "blocker"
                blocker.write_text("x", encoding="utf-8")
                code, _out, err = run_main(
                    "scan",
                    f"http://127.0.0.1:{server.port}/",
                    "--allow-local",
                    "--output",
                    str(blocker / "report.html"),
                )
            self.assertEqual(code, 1)
            self.assertIn("could not write", err)

    def test_assessment_error_exits_one(self):
        with patch("webcheck.cli.assess", side_effect=OSError("network unreachable")):
            code, _out, err = run_main("scan", "http://127.0.0.1:9/", "--allow-local")
        self.assertEqual(code, 1)
        self.assertIn("assessment failed", err)

    def test_keyboard_interrupt_exits_one(self):
        with patch("webcheck.cli.assess", side_effect=KeyboardInterrupt):
            code, _out, err = run_main("scan", "http://127.0.0.1:9/", "--allow-local")
        self.assertEqual(code, 1)
        self.assertIn("Interrupted", err)

    def test_http_error_status_reported_as_answered_not_unavailable(self):
        """A 404 proves the target is reachable — wording must say so."""
        with LocalServer() as server, tempfile.TemporaryDirectory() as tmp:
            output = str(Path(tmp) / "nf.json")
            code, out, _err = run_main(
                "scan",
                f"http://127.0.0.1:{server.port}/missing",
                "--allow-local",
                "--format",
                "json",
                "--output",
                output,
            )
            doc = json.loads(Path(output).read_text(encoding="utf-8"))
        self.assertEqual(code, 1)
        self.assertIn("target answered HTTP 404", out)
        self.assertNotIn("target unavailable", out)
        self.assertIn("2xx", doc["limitations"])
        self.assertIsNone(doc["score"])

    def test_summary_https_line_fails_when_handshake_failed(self):
        from webcheck.cli import _summary_lines

        report = {
            "url": "https://bad.test/",
            "final": "https://bad.test/",
            "score": None,
            "findings": [
                {
                    "id": "availability",
                    "title": "Availability",
                    "category": "Availability",
                    "severity": "High",
                    "state": "fail",
                    "confidence": "high",
                    "description": "",
                    "evidence": "TLS handshake failed",
                    "impact": "",
                    "remediation": "",
                }
            ],
        }
        text = "\n".join(_summary_lines(report))
        self.assertIn("HTTPS: FAIL (TLS handshake failed)", text)
        self.assertIn("target unavailable", text)


if __name__ == "__main__":
    unittest.main()
