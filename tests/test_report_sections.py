"""V3 report sections: categories, confidence, cookie safety, new checks."""

import json
import unittest
from io import BytesIO
from unittest.mock import patch

from pypdf import PdfReader

from webcheck.assessment import assess
from webcheck.pdf import render

URL = "https://example.test/"


def flow(html='<html lang="en"><title>Safe</title><h1>One</h1></html>', headers=None):
    """Run assess() with a scripted check_url that never touches the network."""

    def get(url, timeout, probe=None, **kwargs):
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
        patch("webcheck.assessment.check_url", side_effect=get),
        patch("webcheck.assessment.time.sleep"),
    ):
        return assess(URL)


class ReportSections(unittest.TestCase):
    def test_every_check_carries_category_and_confidence(self):
        report = flow()
        self.assertTrue(report["checks"])
        for row in report["checks"]:
            with self.subTest(row=row["name"]):
                self.assertIn(row["category"], {
                    "Availability", "TLS", "Headers", "Cookies", "HTML",
                    "Configuration", "Performance",
                })
                self.assertIn(row["confidence"], {"high", "medium", "low"})

    def test_v3_sections_present_on_plain_success(self):
        names = {row["name"] for row in flow()["checks"]}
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
        report = flow()
        self.assertEqual(report["score"], 95 - 4 * 9)
        self.assertEqual(report["version"], "2.1")
        self.assertEqual(report["mode"], "public")

    def test_server_disclosure_only_when_evidence_exists(self):
        without = {row["name"] for row in flow()["checks"]}
        self.assertNotIn("Server disclosure", without)
        with_banner = {
            row["name"]
            for row in flow(headers={"server": "UnitTest 9.9"})["checks"]
        }
        self.assertIn("Server disclosure", with_banner)

    def test_cors_row_only_when_header_present(self):
        self.assertNotIn(
            "Cross-origin resource sharing",
            {row["name"] for row in flow()["checks"]},
        )
        report = flow(headers={"access-control-allow-origin": "*"})
        row = [
            r for r in report["checks"] if r["name"] == "Cross-origin resource sharing"
        ][0]
        self.assertIn("*", row["evidence"])

    def test_cookie_row_never_contains_cookie_values(self):
        secret = "session=TOPSECRETVALUE123"
        report = flow(
            headers={"set-cookie": f"{secret}; HttpOnly; SameSite=Lax; Secure"}
        )
        blob = json.dumps(report)
        self.assertNotIn("TOPSECRETVALUE123", blob)
        self.assertNotIn("session=", blob)
        row = [r for r in report["checks"] if r["name"] == "Cookies"][0]
        self.assertIn("HttpOnly yes", row["evidence"])
        self.assertEqual(row["state"], "pass")

    def test_cookie_missing_httponly_is_a_low_finding(self):
        report = flow(headers={"set-cookie": "session=abc; SameSite=Lax"})
        row = [r for r in report["checks"] if r["name"] == "Cookies"][0]
        self.assertEqual(row["severity"], "Low")
        self.assertEqual(row["state"], "warning")
        self.assertIn("HttpOnly", row["remediation"])
        self.assertNotIn("abc", json.dumps(report))

    def test_duplicate_set_cookie_is_never_parsed_or_leaked(self):
        report = flow(headers={"set-cookie": "duplicate"})
        row = [r for r in report["checks"] if r["name"] == "Cookies"][0]
        self.assertEqual(row["state"], "info")
        self.assertIn("not evaluated", row["evidence"])

    def test_mixed_content_row_only_on_https_with_plain_sources(self):
        html = '<html><head><title>x</title></head><img src="http://cdn.test/a.png"></html>'
        report = flow(html=html)
        row = [r for r in report["checks"] if r["name"] == "Mixed content"][0]
        self.assertEqual(row["severity"], "Low")
        self.assertEqual(row["state"], "warning")

    def test_heading_structure_reflected(self):
        row = [
            r for r in flow(html="<html><body><h1>A</h1><h2>B</h2></body></html>")["checks"]
            if r["name"] == "Heading structure"
        ][0]
        self.assertIn("1 level-1", row["evidence"])
        self.assertEqual(row["state"], "pass")

    def test_auxiliary_probe_failure_is_visible_not_silent(self):
        # The scripted check_url raises for auxiliary calls (signature
        # mismatch), which must surface as an explicit row, never a skip.
        report = flow()
        robots = [r for r in report["checks"] if r["name"] == "robots.txt"][0]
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

        with patch("webcheck.assessment.check_url", side_effect=failing):
            report = assess(URL)
        availability = [
            r for r in report["checks"] if r["name"] == "Availability"
        ][0]
        self.assertEqual(availability["state"], "fail")
        self.assertEqual(report["score"], None)
        for row in report["checks"]:
            self.assertIn("category", row)

    def test_pdf_renders_new_rows(self):
        report = flow()
        doc = PdfReader(BytesIO(render(report)))
        text = "".join(page.extract_text() for page in doc.pages)
        self.assertIn("Availability", text)
        self.assertIn("Performance", text)
        self.assertNotIn("/OpenAction", doc.root_object)


if __name__ == "__main__":
    unittest.main()
