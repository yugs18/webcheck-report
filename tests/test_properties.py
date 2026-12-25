"""Bounded, deterministic property and fuzz tests for pure WebCheck code."""

from __future__ import annotations

import ipaddress
import json
import unittest
from http.client import HTTPException
from io import BytesIO
from types import SimpleNamespace

from hypothesis import given, settings
from hypothesis import strategies as st

from webcheck.checks.cookies import cookie_row
from webcheck.checks.headers import RULES, quality
from webcheck.checks.html import indicators
from webcheck.network import (
    HeaderReader,
    LimitedResponse,
    Probe,
    is_approved_public_ip,
    is_loopback_ip,
    normalize_hostname,
    target,
    validate_url,
)
from webcheck.reports.html import render as render_html
from webcheck.reports.json import document as json_document
from webcheck.reports.json import render_bytes as render_json
from webcheck.reports.pdf import render as render_pdf
from webcheck.reports.sarif import document as sarif_document
from webcheck.reports.sarif import render_bytes as render_sarif

_BOUNDED = settings(max_examples=48, deadline=None, derandomize=True)
_REPORT_BOUNDED = settings(max_examples=16, deadline=None, derandomize=True)
_URL_HOSTS = (
    "example.test",
    "bücher.example",
    "faß.example",
    "localhost",
    "localhost.",
    "127.0.0.1",
    "127.1",
    "user:pass@example.test",
    "example..test",
    "[::1]",
    "[2606:4700:4700::1111]",
    "[::ffff:127.0.0.1]",
    "[::1%25lo]",
)


def _full_report(findings: list[dict]) -> dict:
    return {
        "schema": "webcheck-report/1.0",
        "url": "https://example.test/",
        "utc": "2026-12-24T00:00:00+00:00",
        "final": "https://example.test/",
        "mode": "public",
        "coverage": 100,
        "complete": True,
        "observations": {},
        "dns": {"mode": "public", "seconds": None, "record_counts": {}, "records": []},
        "chain": [],
        "score": None,
        "findings": findings,
        "summary": {"pass": 0, "fail": 0, "warning": 0, "info": 0},
        "limitations": "Controlled property test.",
    }


def _generated_finding(text: str, severity: str = "Low") -> dict:
    return {
        "id": "property-test",
        "title": "Property " + text[:48],
        "category": "Headers",
        "severity": severity,
        "state": "warning",
        "confidence": "medium",
        "description": text,
        "evidence": text,
        "impact": text,
        "remediation": text,
    }


class UrlProperties(unittest.TestCase):
    @_BOUNDED
    @given(value=st.text(max_size=512))
    def test_url_validation_and_target_are_total_for_text(self, value: str):
        self.assertIsInstance(validate_url(value), bool)
        try:
            normalized = target(value, allow_local=True)
        except ValueError:
            return
        self.assertTrue(normalized.startswith(("http://", "https://")))
        self.assertNotIn("#", normalized)
        self.assertEqual(target(normalized, allow_local=True), normalized)

    @_BOUNDED
    @given(
        scheme=st.sampled_from(("http", "https", "ftp", "")),
        host=st.sampled_from(_URL_HOSTS),
        port=st.sampled_from(
            ("", ":80", ":443", ":0", ":8080", ":65535", ":65536", ":x", ":")
        ),
        path=st.text(
            alphabet=st.characters(min_codepoint=33, max_codepoint=126), max_size=48
        ),
    )
    def test_url_component_combinations_normalize_or_reject(
        self, scheme, host, port, path
    ):
        candidate = f"{scheme}://{host}{port}/{path}"
        try:
            normalized = target(candidate, allow_local=True)
        except ValueError:
            return
        self.assertEqual(target(normalized, allow_local=True), normalized)

    @_BOUNDED
    @given(address=st.ip_addresses())
    def test_ipv4_and_ipv6_policy_helpers_are_total(self, address):
        value = str(address)
        self.assertIsInstance(is_approved_public_ip(value), bool)
        self.assertIsInstance(is_loopback_ip(value), bool)
        if isinstance(address, ipaddress.IPv4Address) and address.is_loopback:
            self.assertTrue(is_loopback_ip(value))
        if isinstance(
            address, ipaddress.IPv6Address
        ) and address == ipaddress.IPv6Address("::1"):
            self.assertTrue(is_loopback_ip(value))

    @_BOUNDED
    @given(host=st.text(max_size=256))
    def test_hostname_normalization_returns_ascii_or_value_error(self, host: str):
        try:
            normalized = normalize_hostname(host)
        except ValueError:
            return
        self.assertTrue(normalized.isascii())
        self.assertEqual(normalized, normalized.lower())


class HttpAndCheckProperties(unittest.TestCase):
    @_BOUNDED
    @given(data=st.binary(max_size=40000))
    def test_header_reader_is_bounded_for_arbitrary_bytes(self, data: bytes):
        reader = HeaderReader(BytesIO(data))
        total = 0
        try:
            for _ in range(8):
                line = reader.readline()
                total += len(line)
                if not line:
                    break
        except HTTPException as error:
            self.assertIn("limit", str(error).lower())
        self.assertLessEqual(total, 32768)

    @_BOUNDED
    @given(raw_headers=st.binary(max_size=512))
    def test_limited_http_response_parser_never_leaks_unexpected_parser_errors(
        self, raw_headers: bytes
    ):
        raw = b"HTTP/1.1 200 OK\r\n" + raw_headers + b"\r\n\r\n<body>"
        sock = SimpleNamespace(makefile=lambda *_args, **_kwargs: BytesIO(raw))
        response = LimitedResponse(sock)
        try:
            response.begin()
            Probe().inspect(response)
        except HTTPException, OSError, ValueError:
            pass
        finally:
            response.close()

    @_BOUNDED
    @given(
        status=st.sampled_from((200, 302, 404, 500, 599, 999)),
        headers=st.lists(
            st.tuples(
                st.sampled_from(
                    (
                        "Content-Type",
                        "Content-Length",
                        "Transfer-Encoding",
                        "Location",
                        "Set-Cookie",
                        "X-Test",
                        " bad-name",
                    )
                ),
                st.text(
                    alphabet=st.characters(min_codepoint=32, max_codepoint=126),
                    max_size=64,
                ),
            ),
            max_size=16,
        ),
    )
    def test_structured_http_headers_and_duplicate_fields_are_bounded(
        self, status, headers
    ):
        header_bytes = b"".join(
            name.encode("ascii") + b":" + value.encode("ascii") + b"\r\n"
            for name, value in headers
        )
        raw = (
            f"HTTP/1.1 {status} Generated\r\n".encode("ascii") + header_bytes + b"\r\n"
        )
        sock = SimpleNamespace(makefile=lambda *_args, **_kwargs: BytesIO(raw))
        response = LimitedResponse(sock)
        try:
            response.begin()
            Probe().inspect(response)
        except HTTPException, OSError, ValueError:
            pass
        finally:
            response.close()

    @_BOUNDED
    @given(name=st.text(min_size=1, max_size=24), value=st.text(max_size=96))
    def test_cookie_values_do_not_escape_into_findings(self, name: str, value: str):
        marker = "PROPERTY_SECRET_" + value
        row = cookie_row(f'{name}="{marker}"; SameSite=Lax', "https://example.test/")
        if row is not None:
            self.assertNotIn(marker, row.evidence)
            self.assertLessEqual(len(row.evidence), 240)

    @_BOUNDED
    @given(
        attributes=st.lists(
            st.sampled_from(
                (
                    "Secure",
                    "HttpOnly",
                    "SameSite=Lax",
                    "SameSite=Strict",
                    "SameSite=None",
                    "SameSite=invalid",
                )
            ),
            max_size=12,
        )
    )
    def test_cookie_attribute_order_and_duplicates_never_leak_values(self, attributes):
        marker = "PROPERTY_DUPLICATE_ATTRIBUTE_SECRET"
        raw_cookie = "session=" + marker
        if attributes:
            raw_cookie += "; " + "; ".join(attributes)
        row = cookie_row(raw_cookie, "https://example.test/")
        if row is not None:
            self.assertNotIn(marker, row.evidence)
            self.assertLessEqual(len(row.evidence), 240)

    @_BOUNDED
    @given(raw=st.text(max_size=2048))
    def test_html_indicators_accept_arbitrary_bounded_text(self, raw: str):
        counts = indicators(raw)
        self.assertIsInstance(counts, dict)
        self.assertTrue(
            all(isinstance(value, int) and value >= 0 for value in counts.values())
        )

    @_BOUNDED
    @given(name=st.sampled_from(tuple(RULES)), value=st.text(max_size=256))
    def test_security_header_quality_is_total_for_supported_headers(self, name, value):
        self.assertIn(
            quality(name, value),
            {"ok", "review", "weak", "misconfigured", "missing", "ambiguous"},
        )


class ReportProperties(unittest.TestCase):
    @_REPORT_BOUNDED
    @given(text=st.text(max_size=96))
    def test_unicode_and_special_text_round_trips_across_json_and_sarif(
        self, text: str
    ):
        report = _full_report([_generated_finding(text)])
        encoded_json = render_json(report)
        encoded_sarif = render_sarif(report)
        self.assertEqual(json.loads(encoded_json), json_document(report))
        self.assertEqual(json.loads(encoded_sarif), sarif_document(report))
        self.assertEqual(encoded_json, render_json(report))
        self.assertEqual(encoded_sarif, render_sarif(report))
        rendered_html = render_html(report)
        self.assertIsInstance(rendered_html, str)
        if text:
            import html

            self.assertIn(html.escape(text, quote=True), rendered_html)
        pdf = render_pdf(report)
        self.assertTrue(pdf.startswith(b"%PDF"))

    @_REPORT_BOUNDED
    @given(texts=st.lists(st.text(max_size=32), max_size=80))
    def test_large_bounded_finding_lists_render_without_data_loss(self, texts):
        findings = [_generated_finding(text) for text in texts]
        report = _full_report(findings)
        parsed_json = json.loads(render_json(report))
        parsed_sarif = json.loads(render_sarif(report))
        self.assertEqual(len(parsed_json["findings"]), len(findings))
        self.assertEqual(len(parsed_sarif["runs"][0]["results"]), len(findings))
        self.assertIsInstance(render_html(report), str)

    def test_empty_findings_render_in_every_supported_format(self):
        report = _full_report([])
        self.assertEqual(json.loads(render_json(report))["findings"], [])
        self.assertEqual(json.loads(render_sarif(report))["runs"][0]["results"], [])
        self.assertIn("WebCheck Report", render_html(report))
        self.assertTrue(render_pdf(report).startswith(b"%PDF"))


if __name__ == "__main__":
    unittest.main()
