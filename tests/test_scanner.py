"""Scanner tests: redirect handling, evidence gates, scoring stability, failure schemas, and rendering inputs."""

import json
import socket
import ssl
import unittest
from http.client import HTTPException, HTTPResponse
from io import BytesIO
from types import SimpleNamespace
from typing import cast
from unittest.mock import Mock, patch

import dns.exception
import dns.rrset
from pypdf import PdfReader

try:  # works under `discover -s tests` and as a package
    from test_network import (
        CA_CERT,
        SERVER_CERT,
        SERVER_KEY,
        LocalHTTPSTestServer,
    )
except ImportError:  # pragma: no cover
    from tests.test_network import (
        CA_CERT,
        SERVER_CERT,
        SERVER_KEY,
        LocalHTTPSTestServer,
    )
from webcheck.checks.cookies import cookie_row
from webcheck.checks.headers import quality
from webcheck.models import safe_error, score
from webcheck.network import LIMIT, Probe, resolve_public_host, target
from webcheck.reports.pdf import render
from webcheck.scanner import assess

# --- migrated from test_assessment.py ---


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
        cast(
            socket.socket,
            SimpleNamespace(
                makefile=lambda *args: BytesIO(b"HTTP/1.1 200 OK\r\n" + raw)
            ),
        )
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
        patch("webcheck.scanner.check_url", side_effect=get),
        patch("webcheck.scanner.time.sleep"),
    ):
        return assess(url)


class StrictTests(unittest.TestCase):
    def test_assess_rejects_nonpositive_timeout(self):
        with self.assertRaises(ValueError):
            assess("https://example.test/", timeout=0)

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
                patch("webcheck.network._bounded_getaddrinfo", return_value=[addr]),
                self.assertRaises(ValueError),
            ):
                resolve_public_host("example.test", 80)

    @patch("webcheck.network.dns.resolver.Resolver")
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

    @patch("webcheck.network.dns.resolver.Resolver")
    def test_mixed_and_timeout(self, resolver):
        resolver.return_value.resolve.side_effect = [
            answer("A", PUBLIC, "10.0.0.1"),
            dns.exception.Timeout(),
        ]
        with self.assertRaises(ValueError):
            Probe().resolve("example.test", 80, 3)
        with self.assertRaises(TimeoutError):
            Probe().resolve("example.test", 80, 3)

    @patch("webcheck.scanner.time.sleep")
    @patch("webcheck.network.socket.socket")
    @patch("webcheck.network.dns.resolver.Resolver")
    def test_rebinding_blocked_on_second_hop(self, resolver, sock, sleep):
        resolver.return_value.resolve.side_effect = [
            answer("A", PUBLIC),
            answer("AAAA", "2606:4700:4700::1111"),
            answer("A", "127.0.0.1"),
        ]
        response_bytes = BytesIO(b"HTTP/1.1 302 Found\r\nLocation: /next\r\n\r\n")
        sock.return_value.recv.side_effect = lambda size: response_bytes.read(size)
        with patch("socket.getaddrinfo", side_effect=AssertionError):
            report = assess("http://example.test")
        sock.return_value.connect.assert_called_once_with((PUBLIC, 80))
        self.assertIsNone(report["score"])
        self.assertEqual(len(report["chain"]), 2)
        self.assertIn("DNS", report["findings"][-1]["evidence"])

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
            "limit", flow(["/1", "/2", "/3", "/4", "/5"])["findings"][-1]["evidence"]
        )

    def test_upgrade(self):
        report = flow([URL], url="http://example.test")
        self.assertEqual(report["final"], URL)
        self.assertEqual(report["findings"][0]["title"], "HTTPS upgrade")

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
        self.assertIsInstance(p.html, str)
        self.assertEqual(len(p.html or ""), LIMIT)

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
        rows = {x["title"]: x for x in r["findings"]}
        self.assertEqual(rows["title"]["evidence"], "A & B")
        self.assertEqual(rows["canonical"]["state"], "warning")
        self.assertEqual(rows["robots"]["state"], "warning")
        self.assertEqual(r["score"], 95 - 10 * 4)
        self.assertEqual(score(list(reversed(r["findings"]))), r["score"])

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
            patch("webcheck.network.ssl.create_default_context", return_value=ctx),
        ):
            r = assess(URL)
            self.assertEqual(r["chain"][0]["status"], 200)
            self.assertGreater(r["chain"][0]["tls"]["days"], 0)

    def test_certificate_failure_cleanup(self):
        from webcheck.network import check_url

        p = Probe()
        with patch("webcheck.network.PinnedHTTPSConnection") as cls:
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

    def test_early_header_limit(self):
        from webcheck.network import LimitedResponse

        stream = BytesIO(
            b"HTTP/1.1 100 Continue\r\nX: "
            + b"a" * 20000
            + b"\r\n\r\nHTTP/1.1 200 OK\r\nY: "
            + b"b" * 20000
            + b"\r\n\r\n"
        )
        r = LimitedResponse(
            cast(socket.socket, SimpleNamespace(makefile=lambda *args: stream))
        )
        with self.assertRaises(HTTPException):
            r.begin()
        self.assertLessEqual(stream.tell(), 32769)
        r.close()
        self.assertTrue(stream.closed)


# --- migrated from test_report_sections.py ---

"""V3 report sections: categories, confidence, cookie safety, new checks."""


URL = "https://example.test/"


def sections_flow(
    html='<html lang="en"><title>Safe</title><h1>One</h1></html>', headers=None
):
    """Run assess() with a scripted check_url that never touches the network."""

    def get(url, timeout, probe=None, **kwargs):
        assert probe is not None
        probe.html = html
        for key, value in (headers or {}).items():
            probe.headers[key] = value
        return {
            "url": url,
            "status_code": 200,
            "headers": {},
            "elapsed_seconds": 0.1,
            "error": None,
        }

    with (
        patch("webcheck.scanner.check_url", side_effect=get),
        patch("webcheck.scanner.time.sleep"),
    ):
        return assess(URL)


class ReportSections(unittest.TestCase):
    def test_every_check_carries_category_and_confidence(self):
        report = sections_flow()
        self.assertTrue(report["findings"])
        for row in report["findings"]:
            with self.subTest(row=row["title"]):
                self.assertIn(
                    row["category"],
                    {
                        "Availability",
                        "TLS",
                        "Headers",
                        "Cookies",
                        "HTML",
                        "Configuration",
                        "Performance",
                    },
                )
                self.assertIn(row["confidence"], {"high", "medium", "low"})

    def test_v3_sections_present_on_plain_success(self):
        names = {row["title"] for row in sections_flow()["findings"]}
        for expected in (
            "Availability",
            "cross-origin-opener-policy",
            "cross-origin-resource-policy",
            "cross-origin-embedder-policy",
            "Heading structure",
            "Performance",
            "robots.txt",
            "Sitemap",
            "Favicon",
        ):
            self.assertIn(expected, names)

    def test_score_still_excludes_informational_rows(self):
        # Low-severity rows: 6 missing headers + description + viewport +
        # canonical. All V3 informational rows contribute zero deduction.
        report = sections_flow()
        self.assertEqual(report["score"], 95 - 4 * 9)
        self.assertEqual(report["schema"], "webcheck-report/1.0")
        self.assertEqual(report["mode"], "public")

    def test_server_disclosure_only_when_evidence_exists(self):
        without = {row["title"] for row in sections_flow()["findings"]}
        self.assertNotIn("Server disclosure", without)
        with_banner = {
            row["title"]
            for row in sections_flow(headers={"server": "UnitTest 9.9"})["findings"]
        }
        self.assertIn("Server disclosure", with_banner)

    def test_cors_row_only_when_header_present(self):
        self.assertNotIn(
            "Cross-origin resource sharing",
            {row["title"] for row in sections_flow()["findings"]},
        )
        report = sections_flow(headers={"access-control-allow-origin": "*"})
        row = [
            r
            for r in report["findings"]
            if r["title"] == "Cross-origin resource sharing"
        ][0]
        self.assertIn("*", row["evidence"])

    def test_cookie_row_never_contains_cookie_values(self):
        secret = "session=TOPSECRETVALUE123"
        report = sections_flow(
            headers={"set-cookie": f"{secret}; HttpOnly; SameSite=Lax; Secure"}
        )
        blob = json.dumps(report)
        self.assertNotIn("TOPSECRETVALUE123", blob)
        self.assertNotIn("session=", blob)
        row = [r for r in report["findings"] if r["title"] == "Cookies"][0]
        self.assertIn("HttpOnly yes", row["evidence"])
        self.assertEqual(row["state"], "pass")

    def test_cookie_missing_httponly_is_a_low_finding(self):
        report = sections_flow(headers={"set-cookie": "session=abc; SameSite=Lax"})
        row = [r for r in report["findings"] if r["title"] == "Cookies"][0]
        self.assertEqual(row["severity"], "Low")
        self.assertEqual(row["state"], "warning")
        self.assertIn("HttpOnly", row["remediation"])
        self.assertNotIn("abc", json.dumps(report))

    def test_duplicate_set_cookie_is_never_parsed_or_leaked(self):
        report = sections_flow(headers={"set-cookie": "duplicate"})
        row = [r for r in report["findings"] if r["title"] == "Cookies"][0]
        self.assertEqual(row["state"], "info")
        self.assertIn("not evaluated", row["evidence"])

    def test_cookie_attribute_text_in_name_or_value_is_ignored(self):
        for raw_cookie in (
            "httponly=token",
            "httponly_session=token",
            "samesite=lax",
            'session="token; httponly; samesite=lax"',
        ):
            with self.subTest(raw_cookie=raw_cookie):
                row = cookie_row(raw_cookie, "https://example.test/")
                self.assertIsNotNone(row)
                self.assertIn("HttpOnly no", row.evidence)
                self.assertIn("SameSite not set", row.evidence)

    def test_cookie_samesite_values_and_case_insensitivity(self):
        for value in ("Lax", "Strict", "None"):
            with self.subTest(value=value):
                row = cookie_row(f"session=x; SameSite={value}", "http://example.test/")
                self.assertIn(f"SameSite {value.lower()}", row.evidence)

        row = cookie_row(
            "session = x ; hTtPoNlY ; sAmEsItE = StRiCt ; sEcUrE",
            "https://example.test/",
        )
        self.assertIn("HttpOnly yes", row.evidence)
        self.assertIn("SameSite strict", row.evidence)
        self.assertIn("Secure yes", row.evidence)
        self.assertEqual(row.state, "pass")

    def test_malformed_cookie_attributes_are_reported_as_malformed(self):
        row = cookie_row(
            "session=x; HttpOnly=yes; SameSite=bogus; Secure=yes",
            "https://example.test/",
        )
        self.assertIn("HttpOnly malformed", row.evidence)
        self.assertIn("SameSite invalid", row.evidence)
        self.assertIn("Secure malformed", row.evidence)
        self.assertEqual(row.state, "warning")

    def test_multiple_set_cookie_headers_are_evaluated_independently(self):
        p = Probe()
        p.inspect(
            response(
                b"Set-Cookie: first=x; HttpOnly; SameSite=Lax; Secure\r\n"
                b"Set-Cookie: second=y; SameSite=Strict\r\n\r\n"
            )
        )
        self.assertEqual(len(p.set_cookies), 2)
        row = cookie_row(p.set_cookies, "https://example.test/")
        self.assertIn("2 cookies", row.evidence)
        self.assertIn("HttpOnly 1/2", row.evidence)
        self.assertIn("SameSite 2/2", row.evidence)
        self.assertIn("Secure 1/2", row.evidence)
        self.assertEqual(row.state, "warning")

    def test_mixed_content_row_only_on_https_with_plain_sources(self):
        html = '<html><head><title>x</title></head><img src="http://cdn.test/a.png"></html>'
        report = sections_flow(html=html)
        row = [r for r in report["findings"] if r["title"] == "Mixed content"][0]
        self.assertEqual(row["severity"], "Low")
        self.assertEqual(row["state"], "warning")

    def test_heading_structure_reflected(self):
        row = [
            r
            for r in sections_flow(
                html="<html><body><h1>A</h1><h2>B</h2></body></html>"
            )["findings"]
            if r["title"] == "Heading structure"
        ][0]
        self.assertIn("1 level-1", row["evidence"])
        self.assertEqual(row["state"], "pass")

    def test_auxiliary_probe_failure_is_visible_not_silent(self):
        # The scripted check_url raises for auxiliary calls (signature
        # mismatch), which must surface as an explicit row, never a skip.
        report = sections_flow()
        robots = [r for r in report["findings"] if r["title"] == "robots.txt"][0]
        self.assertTrue(robots["evidence"])

    def test_failure_report_keeps_schema(self):
        def failing(url, timeout, probe=None, **kwargs):
            return {
                "url": url,
                "status_code": None,
                "headers": {},
                "elapsed_seconds": 0.1,
                "error": "DNS resolution failed: nope",
            }

        with patch("webcheck.scanner.check_url", side_effect=failing):
            report = assess(URL)
        availability = [r for r in report["findings"] if r["title"] == "Availability"][
            0
        ]
        self.assertEqual(availability["state"], "fail")
        self.assertEqual(report["score"], None)
        for row in report["findings"]:
            self.assertIn("category", row)

    def test_pdf_renders_new_rows(self):
        report = sections_flow()
        doc = PdfReader(BytesIO(render(report)))
        text = "".join(page.extract_text() for page in doc.pages)
        self.assertIn("Availability", text)
        self.assertIn("Performance", text)
        self.assertNotIn("/OpenAction", doc.root_object)


class TestSafeErrorPrecision(unittest.TestCase):
    """TLS failure reasons must stay specific enough to act on."""

    def test_eof_during_handshake_is_named(self):
        message = (
            "TLS negotiation failed: [SSL: UNEXPECTED_EOF_WHILE_READING] "
            "EOF occurred in violation of protocol (_ssl.c:1035)"
        )
        self.assertEqual(safe_error(message), "TLS connection closed during handshake")

    def test_handshake_timeout_is_not_budget_timeout(self):
        message = (
            "Network operation timed out: _ssl.c:1018: "
            "The handshake operation timed out"
        )
        self.assertEqual(safe_error(message), "TLS handshake timed out")

    def test_verify_errors_keep_priority(self):
        self.assertEqual(
            safe_error("TLS certificate verification failed: hostname mismatch"),
            "TLS hostname mismatch",
        )
        self.assertEqual(
            safe_error("TLS certificate verification failed: certificate has expired"),
            "TLS certificate expired",
        )

    def test_generic_tls_failure_still_maps(self):
        self.assertEqual(
            safe_error("TLS negotiation failed: unexpected record"),
            "TLS handshake failed",
        )


if __name__ == "__main__":
    unittest.main()
