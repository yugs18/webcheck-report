import json
import socket
import ssl
import subprocess
import tempfile
import unittest
from http.client import HTTPException, HTTPResponse
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import dns.exception
import dns.rrset
from pypdf import PdfReader
from test_https_integration import (
    CA_CERT,
    SERVER_CERT,
    SERVER_KEY,
    LocalHTTPSTestServer,
)

from webcheck import review
from webcheck.assessment import assess, quality, score
from webcheck.http_client import resolve_public_host
from webcheck.pdf import render
from webcheck.probe import LIMIT, Probe, target
from webcheck.supervisor import run

URL = "https://example.test/"
PUBLIC = "8.8.8.8"


def answer(kind, *ips):
    rr = dns.rrset.from_text("service.test.", 60, "IN", kind, *ips)
    alias = dns.rrset.from_text("example.test.", 20, "IN", "CNAME", "service.test.")

    class Answer:
        response = SimpleNamespace(answer=[alias, rr])
        rrset = rr

        def __iter__(self):
            return iter(rr)

    return Answer()


def response(raw):
    r = HTTPResponse(
        SimpleNamespace(makefile=lambda *args: BytesIO(b"HTTP/1.1 200 OK\r\n" + raw))
    )
    r.begin()
    return r


def flow(
    locations=(), html='<html lang="en"><title>Safe</title></html>', url=URL, error=None
):
    redirects = iter(locations)

    def get(url, timeout, probe):
        loc = next(redirects, None)
        if loc:
            probe.headers["location"] = loc
        probe.html = html
        return {
            "status_code": 302 if loc else 200,
            "elapsed_seconds": 0.1,
            "error": error,
        }

    with (
        patch("webcheck.assessment.check_url", side_effect=get),
        patch("webcheck.assessment.time.sleep"),
    ):
        return assess(url)


class StrictTests(unittest.TestCase):
    def test_input_policy(self):
        for host in (
            "localhost",
            "foo.localhost",
            "127.1",
            "0x7f000001",
            "2130706433",
            "0177.0.0.1",
            "127.0.0.1",
            "10.1.2.3",
            "169.254.169.254",
            "168.63.129.16",
            "[::ffff:127.0.0.1]",
            "[::]",
            "[fe80::1]",
            "[fc00::1]",
            "[ff02::1]",
            "[::1]",
            "[64:ff9b::a00:1]",
            "a:b@foo.test",
            "foo.test:22",
            "foo.test:0",
            "foo.test:80",
            "foo.test:",
            "foo.test%00",
        ):
            with self.subTest(host=host), self.assertRaises(ValueError):
                target("https://" + host)
        for bad in (
            "#fragment",
            "?secret",
            "..",
            "%2e%2e/",
            "%0d%0a",
            "%252e",
            "%5c",
            "x\r\ny",
            "x\\y",
            "a" * 2050,
            "%zz",
            "%FF",
            "%2f",
        ):
            with self.subTest(path=bad), self.assertRaises(ValueError):
                target(URL + bad)

    def test_normalize(self):
        self.assertEqual(
            target("https://BÜCHER.example.:443"), "https://xn--bcher-kva.example/"
        )
        self.assertEqual(
            target("https://[2606:4700:4700::1111]"), "https://[2606:4700:4700::1111]/"
        )

    def test_bad_tuple(self):
        for addr in (
            (),
            (socket.AF_INET, 1, 6, "", (PUBLIC, 81)),
            (socket.AF_INET6, 1, 6, "", (PUBLIC, 80, 0, 0)),
        ):
            with (
                patch("webcheck.http_client._bounded_getaddrinfo", return_value=[addr]),
                self.assertRaises(ValueError),
            ):
                resolve_public_host("example.test", 80)

    @patch("webcheck.probe.dns.resolver.Resolver")
    def test_records(self, resolver):
        obj = resolver.return_value
        obj.resolve.side_effect = [
            answer("A", PUBLIC, "1.1.1.1"),
            answer("AAAA", "2606:4700:4700::1111"),
        ]
        p = Probe()
        self.assertEqual(len(p.resolve("example.test", 443, 3)), 3)
        self.assertIsNone(obj.cache)
        self.assertEqual(p.data["dns"][0]["ttl"], 20)
        self.assertEqual(p.data["dns"][0]["type"], "CNAME")
        self.assertIn("dns_seconds", p.data)

    @patch("webcheck.probe.dns.resolver.Resolver")
    def test_mixed_and_timeout(self, resolver):
        resolver.return_value.resolve.side_effect = [
            answer("A", PUBLIC, "10.0.0.1"),
            dns.exception.Timeout(),
        ]
        with self.assertRaises(ValueError):
            Probe().resolve("example.test", 80, 3)
        with self.assertRaises(TimeoutError):
            Probe().resolve("example.test", 80, 3)

    @patch("webcheck.assessment.time.sleep")
    @patch("webcheck.http_client.socket.socket")
    @patch("webcheck.probe.dns.resolver.Resolver")
    def test_rebinding_blocked_on_second_hop(self, resolver, sock, sleep):
        resolver.return_value.resolve.side_effect = [
            answer("A", PUBLIC),
            answer("AAAA", "2606:4700:4700::1111"),
            answer("A", "127.0.0.1"),
        ]
        sock.return_value.makefile.return_value = BytesIO(
            b"HTTP/1.1 302 Found\r\nLocation: /next\r\n\r\n"
        )
        with patch("socket.getaddrinfo", side_effect=AssertionError):
            report = assess("http://example.test")
        sock.return_value.connect.assert_called_once_with((PUBLIC, 80))
        self.assertIsNone(report["score"])
        self.assertEqual(len(report["chain"]), 2)
        self.assertIn("DNS", report["checks"][-1]["evidence"])

    def test_bad_redirects(self):
        for location in [
            "http://example.test",
            "https://127.0.0.1",
            "https://other.test",
            "file:///x",
            "//localhost",
            "/",
        ]:
            report = flow([location])
            self.assertIsNone(report["score"])
            self.assertEqual(len(report["chain"]), 1)

    def test_limit(self):
        self.assertIn(
            "limit", flow(["/1", "/2", "/3", "/4", "/5"])["checks"][-1]["evidence"]
        )

    def test_upgrade(self):
        report = flow([URL], url="http://example.test")
        self.assertEqual(report["final"], URL)
        self.assertEqual(report["checks"][0]["name"], "HTTPS upgrade")

    def test_header_heuristics(self):
        for key, v, q in [
            ("strict-transport-security", "max-age=1", "weak"),
            ("strict-transport-security", "max-age=31536000; includeSubDomains", "ok"),
            ("content-security-policy", "default-src 'self'", "ok"),
            ("content-security-policy", "script-src *", "weak"),
            ("x-frame-options", "allow", "misconfigured"),
            ("permissions-policy", "camera=()", "ok"),
            ("referrer-policy", "unsafe-url", "weak"),
            ("x-content-type-options", "nosniff", "ok"),
            ("x-frame-options", "", "missing"),
        ]:
            self.assertEqual(quality(key, v), q)

    def test_body_cap(self):
        p = Probe()
        p.inspect(response(b"Content-Type: text/html\r\n\r\n" + b"a" * (LIMIT + 100)))
        self.assertTrue(p.data["truncated"])
        self.assertEqual(len(p.html), LIMIT)

    def test_encoded_not_read(self):
        p = Probe()
        r = response(b"Content-Type: text/html\r\nContent-Encoding: gzip\r\n\r\nx")
        r.read = Mock()
        p.inspect(r)
        r.read.assert_not_called()

    def test_bad_headers(self):
        for text in [
            b"X: " + b"x" * 33000,
            b"Location: /a\r\nLocation: /b",
            b"Content-Length: abc",
            b"broken",
            b"Content-Type: text/html\r\nContent-Length: 8",
            b"Transfer-Encoding: chunked\r\nContent-Length: 1",
        ]:
            with self.subTest(size=len(text)), self.assertRaises(HTTPException):
                Probe().inspect(response(text + b"\r\n\r\n"))

    def test_score_and_metadata(self):
        r = flow(
            html='<title>A &amp; B</title><meta name="robots" content="noindex"><link rel="canonical" href="/else">'
        )
        rows = {x["name"]: x for x in r["checks"]}
        self.assertEqual(rows["title"]["evidence"], "A & B")
        self.assertEqual(rows["canonical"]["state"], "warning")
        self.assertEqual(rows["robots"]["state"], "warning")
        self.assertEqual(r["score"], 95 - 10 * 4)
        self.assertEqual(score(list(reversed(r["checks"]))), r["score"])

    def test_pdf_text_only(self):
        r = flow(html="<title>&lt;script&gt;Hello</title>")
        doc = PdfReader(BytesIO(render(r)))
        self.assertGreater(len(doc.pages), 1)
        text = "".join(page.extract_text() for page in doc.pages)
        self.assertIn("Hello", text)
        self.assertIn("Availability", text)
        self.assertNotIn("/OpenAction", doc.root_object)

    def test_sanitized_error(self):
        r = flow(error="TLS certificate mismatch /internal/path")
        self.assertNotIn("internal", json.dumps(r))
        self.assertIsNone(r["score"])

    def test_real_tls_assessment(self):
        ctx = ssl.create_default_context(cafile=CA_CERT)
        with (
            LocalHTTPSTestServer(SERVER_CERT, SERVER_KEY) as server,
            patch.object(
                Probe,
                "resolve",
                return_value=[(socket.AF_INET, 1, 6, "", ("127.0.0.1", server.port))],
            ),
            patch("webcheck.http_client.ssl.create_default_context", return_value=ctx),
        ):
            r = assess(URL)
            self.assertEqual(r["chain"][0]["status"], 200)
            self.assertGreater(r["chain"][0]["tls"]["days"], 0)

    def test_supervision(self):
        with (
            patch(
                "webcheck.supervisor.subprocess.run",
                side_effect=subprocess.TimeoutExpired("worker", 22),
            ) as cmd,
            self.assertRaises(subprocess.TimeoutExpired),
        ):
            run(URL)
        self.assertEqual(cmd.call_args.kwargs["env"], {})
        self.assertEqual(cmd.call_args.kwargs["timeout"], 22)

    def test_review_cli(self):
        with (
            tempfile.TemporaryDirectory() as root,
            patch("sys.argv", ["review", URL, "--output", root + "/out"]),
            patch("webcheck.review.run", return_value=flow()),
        ):
            self.assertEqual(review.main(), 0)
            self.assertEqual(
                json.loads(Path(root + "/out.json").read_text())["url"], URL
            )
            self.assertTrue(Path(root + "/out.pdf").read_bytes().startswith(b"%PDF"))

    def test_worker_offline_process(self):
        import sys

        code = """
from unittest.mock import patch
import runpy
with patch('webcheck.probe.Probe.resolve',side_effect=TimeoutError('DNS timeout')):
    runpy.run_module('webcheck.worker',run_name='__main__')
"""
        result = subprocess.run(
            [sys.executable, "-c", code],
            input=URL,
            text=True,
            env={},
            capture_output=True,
            timeout=10,
            check=True,
        )
        self.assertIsNone(json.loads(result.stdout)["score"])

    def test_legacy_redaction(self):
        from webcheck.__main__ import main

        with (
            tempfile.TemporaryDirectory() as root,
            patch("sys.argv", ["check", URL, "--output", root + "/out.json"]),
            patch(
                "webcheck.__main__._run_check_with_wall_clock_limit",
                return_value={
                    "url": URL,
                    "status_code": 200,
                    "headers": {"Set-Cookie": "sensitive"},
                    "elapsed_seconds": 0.1,
                    "error": None,
                },
            ),
        ):
            self.assertEqual(main(), 0)
            self.assertNotIn("sensitive", Path(root + "/out.json").read_text())

    def test_certificate_failure_cleanup(self):
        from webcheck.http_client import check_url

        p = Probe()
        with patch("webcheck.http_client.PinnedHTTPSConnection") as cls:
            cls.return_value.sock.getpeercert.return_value = {}
            r = check_url("https://8.8.8.8/", probe=p)
            self.assertIn("metadata", r["error"])
            cls.return_value.close.assert_called_once()

    def test_special_purpose_ranges(self):
        for url in [
            "https://[2002:101:101::1]",
            "http://192.0.0.8",
            "https://[3fff::1]",
        ]:
            with self.assertRaises(ValueError):
                target(url)

    def test_end_to_end_review(self):
        # Swap only DNS, trust roots and the final test network route. Run a real
        # child, HTTP stack, verified handshake and both output formats.
        import sys

        with (
            LocalHTTPSTestServer(SERVER_CERT, SERVER_KEY) as server,
            tempfile.TemporaryDirectory() as tmp,
        ):
            code = """
from unittest.mock import patch
import ssl,runpy,sys,socket
context=ssl.create_default_context(cafile='tests/fixtures/ca.crt')
connect=socket.socket.connect
port=int(sys.argv[1])
def local_route(sock,destination):
    if destination!=('8.8.8.8',443): raise AssertionError('unexpected destination')
    return connect(sock,('127.0.0.1',port))
with patch('socket.socket.connect',local_route),patch('ssl.create_default_context',return_value=context),patch('webcheck.probe.Probe.resolve',return_value=[(socket.AF_INET,1,6,'',('8.8.8.8',443))]):
    runpy.run_module('webcheck.worker',run_name='__main__')
"""
            launch = subprocess.run

            def harness(cmd, **kwargs):
                return launch([sys.executable, "-c", code, str(server.port)], **kwargs)

            with (
                patch("webcheck.supervisor.subprocess.run", side_effect=harness),
                patch("sys.argv", ["review", URL, "--output", tmp + "/site"]),
            ):
                self.assertEqual(review.main(), 0)
            report = json.loads(Path(tmp + "/site.json").read_text())
            self.assertTrue(report["chain"][0]["tls"]["verified"])
            self.assertIn(
                "Verified TLS", PdfReader(tmp + "/site.pdf").pages[0].extract_text()
            )

    def test_early_header_limit(self):
        from webcheck.probe import LimitedResponse

        stream = BytesIO(
            b"HTTP/1.1 100 Continue\r\nX: "
            + b"a" * 20000
            + b"\r\n\r\nHTTP/1.1 200 OK\r\nY: "
            + b"b" * 20000
            + b"\r\n\r\n"
        )
        r = LimitedResponse(SimpleNamespace(makefile=lambda *args: stream))
        with self.assertRaises(HTTPException):
            r.begin()
        self.assertLessEqual(stream.tell(), 32769)
        r.close()
        self.assertTrue(stream.closed)

    def test_deadline_kills_and_reaps_real_child(self):
        import sys

        launch = subprocess.run
        children = []
        spawn = subprocess.Popen

        def capture(*args, **kw):
            child = spawn(*args, **kw)
            children.append(child)
            return child

        def harness(cmd, **kw):
            self.assertEqual(kw["timeout"], 22)
            kw["timeout"] = 0.12
            return launch([sys.executable, "-c", "import time; time.sleep(5)"], **kw)

        with (
            patch("webcheck.supervisor.subprocess.run", side_effect=harness),
            patch("subprocess.Popen", side_effect=capture),
            self.assertRaises(subprocess.TimeoutExpired),
        ):
            run(URL)
        self.assertLess(children[0].returncode, 0)
