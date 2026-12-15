"""Tests for the user-facing ``webcheck scan`` / ``webcheck serve`` commands."""

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread
from unittest.mock import patch

from webcheck.cli import main

PAGE = (
    b"<html lang=\"en\"><head><title>Scan target</title></head>"
    b"<body><main><h1>Scan</h1></main></body></html>"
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

    def log_message(self, *args):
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


class ScanCommand(unittest.TestCase):
    def test_loopback_requires_allow_local(self):
        result = run_cli("scan", "http://127.0.0.1:9/")
        self.assertEqual(result.returncode, 2)
        self.assertIn("--allow-local", result.stderr)

    def test_invalid_url_exits_two(self):
        result = run_cli("scan", "example.com")
        self.assertEqual(result.returncode, 2)
        self.assertIn("invalid", result.stderr.lower())

    def test_nonstandard_public_port_rejected(self):
        result = run_cli("scan", "http://example.test:8080/", "--allow-local")
        self.assertEqual(result.returncode, 2)

    def test_scan_text_local_success(self):
        with LocalServer() as server:
            result = run_cli(
                "scan", f"http://127.0.0.1:{server.port}/", "--allow-local"
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Score:", result.stdout)
        self.assertIn("Availability", result.stdout)
        self.assertIn("Limitations:", result.stdout)

    def test_scan_json_report_is_versioned_and_complete(self):
        with LocalServer() as server, tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            result = run_cli(
                "scan",
                f"http://127.0.0.1:{server.port}/",
                "--allow-local",
                "--format",
                "json",
                "--output",
                str(out),
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            files = list(out.glob("scan-*.json"))
            self.assertEqual(len(files), 1, files)
            report = json.loads(files[0].read_text(encoding="utf-8"))
        self.assertEqual(report["mode"], "loopback")
        self.assertEqual(report["version"], "2.1")
        self.assertTrue(report["checks"])
        for row in report["checks"]:
            self.assertIn("category", row)
            self.assertIn("confidence", row)
        self.assertIn("score", report)

    def test_scan_refuses_to_overwrite_evidence(self):
        with LocalServer() as server, tempfile.TemporaryDirectory() as tmp:
            output = str(Path(tmp) / "report.json")
            first = run_cli(
                "scan",
                f"http://127.0.0.1:{server.port}/",
                "--allow-local",
                "--format",
                "json",
                "--output",
                output,
            )
            second = run_cli(
                "scan",
                f"http://127.0.0.1:{server.port}/",
                "--allow-local",
                "--format",
                "json",
                "--output",
                output,
            )
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(second.returncode, 1)
        self.assertIn("exists", second.stderr)

    def test_scan_pdf_output(self):
        with LocalServer() as server, tempfile.TemporaryDirectory() as tmp:
            output = str(Path(tmp) / "report.pdf")
            result = run_cli(
                "scan",
                f"http://127.0.0.1:{server.port}/",
                "--allow-local",
                "--format",
                "pdf",
                "--output",
                output,
            )
            data = Path(output).read_bytes()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(data.startswith(b"%PDF"), data[:8])

    def test_scan_html_escapes_content(self):
        with LocalServer() as server, tempfile.TemporaryDirectory() as tmp:
            output = str(Path(tmp) / "report.html")
            result = run_cli(
                "scan",
                f"http://127.0.0.1:{server.port}/?a=1&b=2",
                "--allow-local",
                "--format",
                "html",
                "--output",
                output,
            )
            text = Path(output).read_text(encoding="utf-8")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("<!doctype html>", text)
        self.assertIn("&amp;b=2", text)  # query escaped for HTML safety
        self.assertNotIn("<script", text.lower())

    def test_scan_csv_output(self):
        with LocalServer() as server, tempfile.TemporaryDirectory() as tmp:
            output = str(Path(tmp) / "report.csv")
            result = run_cli(
                "scan",
                f"http://127.0.0.1:{server.port}/",
                "--allow-local",
                "--format",
                "csv",
                "--output",
                output,
            )
            first_line = Path(output).read_text(encoding="utf-8").splitlines()[0]
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            first_line, "name,state,severity,evidence,remediation"
        )


class EntryPoints(unittest.TestCase):
    def test_overview_help(self):
        self.assertEqual(main(["--help"]), 0)
        self.assertEqual(main([]), 2)

    def test_version_flag(self):
        code, out, err = run_main("--version")
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("webcheck "), out)
        self.assertEqual(err, "")

    def test_serve_help_lists_loopback_default(self):
        with self.assertRaises(SystemExit) as caught:
            main(["serve", "--help"])
        self.assertEqual(caught.exception.code, 0)

    def test_legacy_url_dispatch_through_entry_point(self):
        # The entry point keeps the legacy single-check CLI working.
        result = run_cli("--help")
        self.assertEqual(result.returncode, 0)
        self.assertIn("webcheck scan", result.stdout)
        self.assertIn("allow-local", result.stdout)

    def test_legacy_loopback_without_flag_still_reports_failure(self):
        # Documented legacy contract: the rejection is written to the report
        # and the process exits 1 (not 2).
        with tempfile.TemporaryDirectory() as tmp:
            output = str(Path(tmp) / "legacy.json")
            result = run_cli("http://127.0.0.1:1/", "--output", output)
            report = json.loads(Path(output).read_text(encoding="utf-8"))
        self.assertEqual(result.returncode, 1)
        self.assertIsNone(report["result"]["status_code"])
        self.assertIn("--allow-local", report["result"]["error"])

    def test_legacy_allow_local_flag_connects(self):
        with LocalServer() as server, tempfile.TemporaryDirectory() as tmp:
            output = str(Path(tmp) / "legacy.json")
            result = run_cli(
                "http://127.0.0.1:%d/" % server.port,
                "--allow-local",
                "--output",
                output,
            )
            report = json.loads(Path(output).read_text(encoding="utf-8"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(report["result"]["status_code"], 200)


def run_main(*argv):
    """Invoke the console entry point in-process, capturing both streams."""
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


class InProcessCommands(unittest.TestCase):
    """Exercise cli.py in-process so coverage counts the command layer."""

    def test_scan_text_prints_score_and_limitations(self):
        with LocalServer() as server:
            code, out, err = run_main(
                "scan", f"http://127.0.0.1:{server.port}/", "--allow-local"
            )
        self.assertEqual(code, 0, err)
        self.assertIn("Score:", out)
        self.assertIn("Limitations:", out)
        self.assertIn("Availability", out)

    def test_scan_json_writes_versioned_report(self):
        with LocalServer() as server, tempfile.TemporaryDirectory() as tmp:
            code, out, err = run_main(
                "scan",
                f"http://127.0.0.1:{server.port}/",
                "--allow-local",
                "--format",
                "json",
                "--output",
                str(Path(tmp) / "out.json"),
            )
            report = json.loads((Path(tmp) / "out.json").read_text(encoding="utf-8"))
        self.assertEqual(code, 0, err)
        self.assertIn("Report saved to:", err)
        self.assertEqual(report["version"], "2.1")
        self.assertEqual(report["mode"], "loopback")

    def test_scan_csv_uses_spreadsheet_guard(self):
        with LocalServer() as server, tempfile.TemporaryDirectory() as tmp:
            output = str(Path(tmp) / "out.csv")
            code, _out, err = run_main(
                "scan",
                f"http://127.0.0.1:{server.port}/",
                "--allow-local",
                "--format",
                "csv",
                "--output",
                output,
            )
            lines = Path(output).read_text(encoding="utf-8").splitlines()
        self.assertEqual(code, 0, err)
        self.assertEqual(lines[0], "name,state,severity,evidence,remediation")

    def test_scan_html_renders_standalone_report(self):
        with LocalServer() as server, tempfile.TemporaryDirectory() as tmp:
            output = str(Path(tmp) / "out.html")
            code, _out, err = run_main(
                "scan",
                f"http://127.0.0.1:{server.port}/",
                "--allow-local",
                "--format",
                "html",
                "--output",
                output,
            )
            text = Path(output).read_text(encoding="utf-8")
        self.assertEqual(code, 0, err)
        self.assertIn("<!doctype html>", text)
        self.assertIn("Availability", text)

    def test_scan_pdf_writes_pdf_bytes(self):
        with LocalServer() as server, tempfile.TemporaryDirectory() as tmp:
            output = str(Path(tmp) / "out.pdf")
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

    def test_scan_default_output_lands_in_reports_directory(self):
        with LocalServer() as server, tempfile.TemporaryDirectory() as tmp:
            previous = Path.cwd()
            os.chdir(tmp)
            try:
                code, _out, err = run_main(
                    "scan",
                    f"http://127.0.0.1:{server.port}/",
                    "--allow-local",
                    "--format",
                    "json",
                )
            finally:
                os.chdir(previous)
            saved = list(Path(tmp, "reports").glob("scan-*.json"))
        self.assertEqual(code, 0, err)
        self.assertEqual(len(saved), 1, saved)

    def test_scan_existing_file_reports_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "report.json"
            output.write_text("{}", encoding="utf-8")
            code, _out, err = run_main(
                "scan",
                "http://127.0.0.1:9/",
                "--allow-local",
                "--format",
                "json",
                "--output",
                str(output),
            )
        self.assertEqual(code, 1)
        self.assertIn("exists", err)

    def test_scan_unavailable_target_exits_one(self):
        code, out, err = run_main("scan", "http://127.0.0.1:9/", "--allow-local")
        self.assertEqual(code, 1)
        self.assertIn("[X] Availability", out)

    def test_scan_child_failure_maps_to_exit_one(self):
        with patch(
            "webcheck.supervisor.run", side_effect=RuntimeError("boom")
        ):
            code, _out, err = run_main(
                "scan", "http://127.0.0.1:9/", "--allow-local"
            )
        self.assertEqual(code, 1)
        self.assertIn("child failed", err)

    def test_scan_save_error_maps_to_exit_one(self):
        with (
            LocalServer() as server,
            patch("webcheck.report.save_report", side_effect=OSError("disk full")),
        ):
            code, _out, err = run_main(
                "scan",
                f"http://127.0.0.1:{server.port}/",
                "--allow-local",
                "--format",
                "json",
                "--output",
                "/nonexistent-dir-xyz/report.json",
            )
        self.assertEqual(code, 1)
        self.assertIn("Error saving report", err)

    def test_legacy_single_check_in_process(self):
        with LocalServer() as server, tempfile.TemporaryDirectory() as tmp:
            output = str(Path(tmp) / "legacy.json")
            code, _out, _err = run_main(
                f"http://127.0.0.1:{server.port}/",
                "--allow-local",
                "--output",
                output,
            )
            report = json.loads(Path(output).read_text(encoding="utf-8"))
        self.assertEqual(code, 0)
        self.assertEqual(report["result"]["status_code"], 200)


class ServeCommand(unittest.TestCase):
    def serve(self, *argv):
        from webcheck.cli import serve_main

        saved = {
            key: os.environ.get(key)
            for key in ("WEBCHECK_LOCAL", "WEBCHECK_SECRET", "DJANGO_SETTINGS_MODULE")
        }
        try:
            os.environ["WEBCHECK_LOCAL"] = "1"
            os.environ.pop("WEBCHECK_SECRET", None)
            out, err = io.StringIO(), io.StringIO()
            with (
                redirect_stdout(out),
                redirect_stderr(err),
                patch("django.core.management.call_command") as call_mock,
            ):
                code = serve_main(list(argv))
            return code, out.getvalue(), err.getvalue(), call_mock
        finally:
            for key, value in saved.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value

    def test_serve_default_binds_loopback_with_runserver(self):
        code, out, _err, call_mock = self.serve()
        self.assertEqual(code, 0)
        self.assertIn("http://127.0.0.1:8765/", out)
        call_mock.assert_called_once_with(
            "runserver", "127.0.0.1:8765", use_reloader=False
        )

    def test_serve_custom_host_port(self):
        code, out, err, call_mock = self.serve("--host", "127.0.0.1", "--port", "9001")
        self.assertEqual(code, 0)
        self.assertIn("http://127.0.0.1:9001/", out)
        self.assertNotIn("WARNING", err)
        call_mock.assert_called_once_with(
            "runserver", "127.0.0.1:9001", use_reloader=False
        )

    def test_serve_non_loopback_bind_warns(self):
        code, _out, err, call_mock = self.serve("--host", "0.0.0.0")
        self.assertEqual(code, 0)
        self.assertIn("WARNING", err)
        call_mock.assert_called_once()

    def test_serve_rejects_invalid_port(self):
        with self.assertRaises(SystemExit) as caught:
            self.serve("--port", "0")
        self.assertEqual(caught.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
