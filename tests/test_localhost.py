"""Localhost / loopback policy tests: opt-in grammar, resolution,
redirect SSRF, and the CLI permission matrix."""

import socket
import ssl
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread
from unittest.mock import patch

from webcheck.network import (
    check_url,
    is_loopback_host,
    is_loopback_ip,
    is_loopback_url,
    resolve_loopback,
    same_origin,
    target,
    validate_local_url,
)
from webcheck.scanner import assess

PAGE = (
    b'<html lang="en"><head><title>Dev server</title>'
    b'<meta name="viewport" content="width=device-width"></head>'
    b"<body><main><h1>Local</h1></main></body></html>"
)


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(PAGE)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, *args):  # keep test output quiet
        pass


class LocalServer:
    """Plain HTTP fixture on 127.0.0.1 with an ephemeral port."""

    def __enter__(self):
        self.server = HTTPServer(("127.0.0.1", 0), _Handler)
        self.port = self.server.server_address[1]
        self.thread = Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()


class LocalUrlPolicy(unittest.TestCase):
    def test_accepted_loopback_targets(self):
        cases = {
            "http://127.0.0.1:8000/": "http://127.0.0.1:8000/",
            "http://localhost:3000/": "http://localhost:3000/",
            "https://localhost:8443/app?x=1": "https://localhost:8443/app?x=1",
            "http://[::1]:8000/": "http://[::1]:8000/",
            "http://127.0.0.5:5173/path": "http://127.0.0.5:5173/path",
            "http://localhost": "http://localhost/",
            "http://LOCALHOST:8000/": "http://localhost:8000/",
            "http://localhost./": "http://localhost/",
        }
        for url, expected in cases.items():
            with self.subTest(url=url):
                self.assertTrue(is_loopback_url(url))
                self.assertEqual(validate_local_url(url), expected)
                self.assertEqual(target(url, allow_local=True), expected)

    def test_rejected_destinations(self):
        cases = [
            "http://192.168.1.1:8000/",
            "http://10.0.0.1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::ffff:127.0.0.1]:8000/",
            "http://[fd00::1]:8000/",
            "http://[fe80::1]:8000/",
            "http://0.0.0.0:8000/",
            "ftp://127.0.0.1:8000/",
            "http://user:pass@127.0.0.1:8000/",
            "http://127.0.0.1:0/",
            "http://[::1%25eth0]:8000/",
            "http://168.63.129.16/",
            "http://[64:ff9b::a00:1]:8000/",
        ]
        for url in cases:
            with self.subTest(url=url):
                self.assertFalse(is_loopback_url(url))
                with self.assertRaises(ValueError):
                    target(url, allow_local=True)

    def test_rebinding_domains_fail_closed_at_resolution(self):
        # Public DNS names that resolve to loopback (localtest.me, nip.io)
        # are not approved by name, so they never take the local path; their
        # loopback answers must then be rejected by the public address policy.
        fake = [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("127.0.0.1", 80),
            ),
        ]
        for host in ("localtest.me", "127.0.0.1.nip.io"):
            url = f"http://{host}/"
            with self.subTest(host=host):
                self.assertFalse(is_loopback_url(url))
                with patch("webcheck.network._bounded_getaddrinfo", return_value=fake):
                    result = check_url(url, timeout=3, allow_local=True)
                self.assertIsNone(result["status_code"])
                self.assertIn("approved", (result["error"] or "").lower())

    def test_fragment_loopback_url_is_rejected_by_validation(self):
        # Structural lookups may see a loopback host, but fragments are never
        # sent over HTTP and the local grammar refuses them outright.
        url = "http://127.0.0.1:8000/#frag"
        self.assertTrue(is_loopback_url(url))
        with self.assertRaises(ValueError):
            validate_local_url(url)
        with self.assertRaises(ValueError):
            target(url, allow_local=True)

    def test_ip_representation_tricks_are_not_loopback(self):
        for host in ("127.1", "0x7f000001", "2130706433", "0177.0.0.1"):
            url = f"http://{host}:8000/"
            with self.subTest(host=host):
                self.assertFalse(is_loopback_url(url))
                with self.assertRaises(ValueError):
                    target(url, allow_local=True)

    def test_is_loopback_ip_edges(self):
        for value in ("127.0.0.1", "127.255.255.255", "::1"):
            self.assertTrue(is_loopback_ip(value), value)
        for value in (
            "::ffff:127.0.0.1",
            "::",
            "fe80::1",
            "fd00::1",
            "10.0.0.1",
            "169.254.169.254",
            "0.0.0.0",
            "8.8.8.8",
            "127.0.0.1%eth0",
            "",
        ):
            self.assertFalse(is_loopback_ip(value), value)

    def test_is_loopback_host_edges(self):
        self.assertTrue(is_loopback_host("localhost"))
        self.assertTrue(is_loopback_host("LOCALHOST."))
        self.assertTrue(is_loopback_host("127.0.0.1"))
        self.assertTrue(is_loopback_host("::1"))
        for host in ("example.com", "localhost.evil.com", "localtest.me", ""):
            self.assertFalse(is_loopback_host(host), host)

    def test_same_origin(self):
        self.assertTrue(
            same_origin("http://127.0.0.1:8000/a", "http://127.0.0.1:8000/b")
        )
        self.assertFalse(
            same_origin("http://127.0.0.1:8000/", "http://127.0.0.1:9000/")
        )
        self.assertFalse(
            same_origin("http://127.0.0.1:8000/", "https://127.0.0.1:8000/")
        )
        self.assertFalse(
            same_origin("http://127.0.0.1:8000/", "http://localhost:8000/")
        )


class LoopbackResolution(unittest.TestCase):
    def test_literal_needs_no_dns(self):
        addresses = resolve_loopback("127.0.0.1", 8000, timeout=1.0)
        self.assertEqual(len(addresses), 1)
        self.assertEqual(addresses[0][4][0], "127.0.0.1")

    def test_non_loopback_host_rejected_before_lookup(self):
        with self.assertRaises(ValueError):
            resolve_loopback("example.com", 80, timeout=1.0)

    def test_localhost_answer_set_must_be_fully_loopback(self):
        fake = [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("127.0.0.1", 80),
            ),
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("93.184.216.34", 80),
            ),
        ]
        with patch("webcheck.network._bounded_getaddrinfo", return_value=fake):
            with self.assertRaises(ValueError):
                resolve_loopback("localhost", 80, timeout=1.0)

    def test_localhost_loopback_answers_accepted(self):
        fake = [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("127.0.0.1", 3000),
            ),
            (
                socket.AF_INET6,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("::1", 3000, 0, 0),
            ),
        ]
        with patch("webcheck.network._bounded_getaddrinfo", return_value=fake):
            addresses = resolve_loopback("localhost", 3000, timeout=1.0)
        self.assertEqual(len(addresses), 2)


class LocalCheckUrl(unittest.TestCase):
    def test_loopback_rejected_without_flag(self):
        result = check_url("http://127.0.0.1:9/", timeout=3)
        self.assertIsNone(result["status_code"])
        self.assertIn("--allow-local", result["error"] or "")

    def test_loopback_hostname_rejected_without_flag(self):
        result = check_url("http://localhost:9/", timeout=3)
        self.assertIsNone(result["status_code"])
        self.assertIn("--allow-local", result["error"] or "")

    def test_rebinding_localhost_answer_fails_closed(self):
        fake = [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("93.184.216.34", 8000),
            ),
        ]
        with patch("webcheck.network._bounded_getaddrinfo", return_value=fake):
            result = check_url("http://localhost:8000/", timeout=3, allow_local=True)
        self.assertIsNone(result["status_code"])
        self.assertIn("non-loopback", result["error"] or "")

    def test_real_loopback_server_with_flag(self):
        with LocalServer() as server:
            result = check_url(
                f"http://127.0.0.1:{server.port}/", timeout=5, allow_local=True
            )
        self.assertIsNone(result["error"])
        self.assertEqual(result["status_code"], 200)

    def test_local_server_without_flag_never_connects(self):
        with LocalServer() as server:
            result = check_url(f"http://127.0.0.1:{server.port}/", timeout=3)
        self.assertIsNone(result["status_code"])
        self.assertIn("--allow-local", result["error"] or "")


class LocalAssessment(unittest.TestCase):
    def test_full_local_assessment_against_real_server(self):
        with LocalServer() as server:
            report = assess(f"http://127.0.0.1:{server.port}/", allow_local=True)
        self.assertEqual(report["mode"], "loopback")
        self.assertIn("Loopback target", report["limitations"])
        rows = {row["title"]: row for row in report["findings"]}
        self.assertEqual(rows["Availability"]["state"], "pass")
        # Loopback plaintext HTTP is an observation, not a High finding.
        self.assertEqual(rows["Transport"]["state"], "info")
        self.assertEqual(rows["Transport"]["severity"], "Informational")
        self.assertIsNotNone(report["score"])
        # Same-origin auxiliary probes ran against the fixture.
        self.assertIn(
            rows["robots.txt"]["evidence"], ("HTTP 200", "Not provided (HTTP 404)")
        )
        self.assertIn(
            rows["Sitemap"]["evidence"], ("HTTP 200", "Not provided (HTTP 404)")
        )
        # Chain stays loopback-only.
        for hop in report["chain"]:
            self.assertTrue(is_loopback_url(hop["url"]))

    def test_repeated_local_assessments_keep_results_independent(self):
        with LocalServer() as server:
            url = f"http://127.0.0.1:{server.port}/"
            reports = [assess(url, allow_local=True, timeout=5) for _ in range(3)]

        for report in reports:
            with self.subTest(utc=report["utc"]):
                self.assertEqual(report["mode"], "loopback")
                self.assertEqual(len(report["chain"]), 1)
                self.assertEqual(report["chain"][0]["status"], 200)
                self.assertEqual(report["dns"]["mode"], "loopback")
                availability = next(
                    row for row in report["findings"] if row["title"] == "Availability"
                )
                self.assertEqual(availability["state"], "pass")

    def test_local_assessment_requires_flag(self):
        with LocalServer() as server:
            with self.assertRaises(ValueError):
                assess(f"http://127.0.0.1:{server.port}/")

    def test_private_and_metadata_targets_rejected_even_with_flag(self):
        for url in (
            "http://192.168.1.1/",
            "http://10.0.0.1:8000/",
            "http://169.254.169.254/latest/meta-data/",
            "http://[fd00::1]:8000/",
        ):
            with self.subTest(url=url), self.assertRaises(ValueError):
                assess(url, allow_local=True)

    def test_local_redirect_cannot_change_origin(self):
        # Same host, different port: blocked by the same-origin local rule.
        with LocalServer() as server:
            origin = f"http://127.0.0.1:{server.port}"
            redirects = iter([f"http://127.0.0.1:{server.port + 1}/"])

            def fake_get(url, timeout, probe=None):
                if url == origin + "/" and next(redirects, None):
                    probe.headers["location"] = f"http://127.0.0.1:{server.port + 1}/"
                    return {
                        "url": url,
                        "status_code": 302,
                        "headers": {},
                        "elapsed_seconds": 0.01,
                        "error": None,
                    }
                return {
                    "url": url,
                    "status_code": 200,
                    "headers": {},
                    "elapsed_seconds": 0.01,
                    "error": None,
                }

            with patch("webcheck.scanner.check_url", side_effect=fake_get):
                report = assess(origin + "/", allow_local=True)
        availability = [
            row for row in report["findings"] if row["title"] == "Availability"
        ][0]
        self.assertEqual(availability["state"], "fail")
        self.assertIn("origin", availability["evidence"])

    def test_local_mode_marked_and_public_mode_unchanged(self):
        with patch("webcheck.scanner.check_url") as mocked:
            mocked.return_value = {
                "url": "https://example.test/",
                "status_code": 200,
                "headers": {},
                "elapsed_seconds": 0.01,
                "error": None,
            }
            report = assess("https://example.test/")
        self.assertEqual(report["mode"], "public")
        self.assertNotIn("Loopback target", report["limitations"])


# --- added during final release audit: local HTTPS coverage ---

FIXTURES = Path(__file__).parent / "fixtures"
LOCAL_CERT = FIXTURES / "local.crt"
LOCAL_KEY = FIXTURES / "local.key"


class TestLocalHTTPS(unittest.TestCase):
    """--allow-local works for HTTPS loopback targets with TLS verification on."""

    def _serve(self):
        # Load the certificate before binding: a missing fixture must fail
        # without leaking a listening socket (ResourceWarning in test output).
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certfile=str(LOCAL_CERT), keyfile=str(LOCAL_KEY))
        server = HTTPServer(("127.0.0.1", 0), _Handler)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return server, thread

    def _stop(self, server, thread):
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

    def test_local_https_assessment_succeeds_with_flag(self):
        server, thread = self._serve()
        try:
            trusted = ssl.create_default_context(cafile=str(LOCAL_CERT))
            with patch(
                "webcheck.network.ssl.create_default_context",
                return_value=trusted,
            ):
                report = assess(
                    f"https://127.0.0.1:{server.server_address[1]}/",
                    allow_local=True,
                )
        finally:
            self._stop(server, thread)

        self.assertEqual(report["mode"], "loopback")
        availability = next(
            row for row in report["findings"] if row["title"] == "Availability"
        )
        self.assertEqual(availability["state"], "pass", availability["evidence"])
        tls_rows = [
            row for row in report["findings"] if row["title"].startswith("Verified TLS")
        ]
        self.assertTrue(tls_rows, "expected TLS metadata rows")
        # Hop evidence must identify the assessed URL so redirect chains do
        # not render as identical duplicate cards.
        self.assertIn("https://127.0.0.1", tls_rows[0]["evidence"])
        self.assertTrue(report["complete"])

    def test_local_https_verification_not_disabled_by_flag(self):
        """Self-signed loopback cert must still fail under default trust."""
        server, thread = self._serve()
        try:
            report = assess(
                f"https://127.0.0.1:{server.server_address[1]}/",
                allow_local=True,
            )
        finally:
            self._stop(server, thread)

        availability = next(
            row for row in report["findings"] if row["title"] == "Availability"
        )
        self.assertEqual(availability["state"], "fail", availability["evidence"])
        self.assertIn("TLS certificate verification failed", availability["evidence"])
        self.assertIsNone(report["score"])
