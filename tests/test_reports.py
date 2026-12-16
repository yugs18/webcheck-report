"""Report rendering and persistence: JSON schema, HTML layout, PDF output."""

import json
import tempfile
import unittest
from io import BytesIO
from pathlib import Path
from unittest.mock import patch

from pypdf import PdfReader

from webcheck.reports.html import render as render_html
from webcheck.reports.json import document, render_bytes, save
from webcheck.reports.pdf import render as render_pdf


def sample_report() -> dict:
    """A realistic report dict in the scanner's output shape."""
    return {
        "schema": "webcheck-report/1.0",
        "url": "https://example.test/",
        "utc": "2026-12-15T00:00:00+00:00",
        "final": "https://example.test/",
        "mode": "public",
        "coverage": 100,
        "complete": True,
        "observations": {"h1": 1},
        "dns": {
            "mode": "public",
            "seconds": 0.01,
            "record_counts": {"A": 1},
            "records": [
                {
                    "type": "A",
                    "name": "example.test.",
                    "ttl": 60,
                    "value": "203.0.113.7",
                }
            ],
        },
        "chain": [
            {
                "url": "https://example.test/",
                "status": 200,
                "seconds": 0.1,
                "dns": [],
                "dns_seconds": 0.01,
            }
        ],
        "score": 76,
        "findings": [
            {
                "id": "availability",
                "title": "Availability",
                "category": "Availability",
                "severity": "Informational",
                "state": "pass",
                "confidence": "high",
                "description": "A response from one location is not uptime.",
                "evidence": "HTTP 200 in 0.1 s",
                "impact": "",
                "remediation": "",
            },
            {
                "id": "content-security-policy",
                "title": "content-security-policy",
                "category": "Headers",
                "severity": "Low",
                "state": "warning",
                "confidence": "high",
                "description": "CSP constrains which resources load.",
                "evidence": "missing",
                "impact": "Injected scripts face fewer obstacles.",
                "remediation": "Restrict script and default sources.",
            },
        ],
        "summary": {"pass": 1, "fail": 0, "warning": 1, "info": 0},
        "limitations": "Authorized single URL only. Not a certification.",
    }


class JsonPersistence(unittest.TestCase):
    """Atomic JSON writing (migrated from the original report tests)."""

    def test_save_writes_valid_json(self):
        report = {"generated_at": "2026-10-17T00:00:00+00:00", "result": {"ok": True}}
        with tempfile.TemporaryDirectory() as temp_dir:
            output_path = Path(temp_dir) / "report.json"
            save(report, str(output_path))
            with output_path.open(encoding="utf-8") as file:
                loaded = json.load(file)
        self.assertEqual(loaded["result"], {"ok": True})
        self.assertEqual(loaded["schema"], "webcheck-report/1.0")
        self.assertEqual(loaded["tool"]["name"], "WebCheck Report")

    def test_non_serializable_report_does_not_create_output(self):
        report = {"invalid_value": object()}
        with tempfile.TemporaryDirectory() as temp_dir:
            output_path = Path(temp_dir) / "nested" / "report.json"
            with self.assertRaises(TypeError):
                save(report, str(output_path))
            self.assertFalse(output_path.exists())
            self.assertFalse(output_path.parent.exists())

    def test_failed_replacement_preserves_existing_report(self):
        report = {"generated_at": "2026-10-24T00:00:00+00:00"}
        with tempfile.TemporaryDirectory() as temp_dir:
            output_path = Path(temp_dir) / "report.json"
            previous_content = '{"previous": true}\n'
            output_path.write_text(previous_content, encoding="utf-8")
            with patch(
                "webcheck.reports.json.os.replace",
                side_effect=OSError("simulated replacement failure"),
            ):
                with self.assertRaisesRegex(OSError, "simulated replacement failure"):
                    save(report, str(output_path))
            self.assertEqual(output_path.read_text(encoding="utf-8"), previous_content)
            self.assertEqual(list(output_path.parent.glob(".report.json.*.tmp")), [])

    def test_save_report_propagates_filesystem_errors(self):
        report = {"generated_at": "2026-10-24T00:00:00+00:00"}
        with tempfile.TemporaryDirectory() as temp_dir:
            blocker = Path(temp_dir) / "not-a-directory"
            blocker.write_text("blocking file", encoding="utf-8")
            with self.assertRaises(OSError):
                save(report, str(blocker / "report.json"))


class JsonSchema(unittest.TestCase):
    """The versioned document carries metadata, findings and measurements."""

    def test_document_structure(self):
        doc = document(sample_report())
        self.assertEqual(doc["schema"], "webcheck-report/1.0")
        self.assertIn("version", doc["tool"])
        self.assertEqual(doc["url"], "https://example.test/")
        self.assertEqual(doc["score"], 76)
        self.assertEqual(len(doc["findings"]), 2)
        self.assertIn("limitations", doc)
        self.assertIn("dns", doc)
        self.assertIn("chain", doc)

    def test_every_finding_has_required_fields(self):
        required = {
            "id",
            "title",
            "category",
            "severity",
            "confidence",
            "state",
            "description",
            "evidence",
            "impact",
            "remediation",
        }
        for finding in document(sample_report())["findings"]:
            with self.subTest(finding=finding["id"]):
                self.assertTrue(required <= set(finding), required - set(finding))
                self.assertIn(
                    finding["severity"],
                    ("Critical", "High", "Medium", "Low", "Informational"),
                )

    def test_render_bytes_is_parseable(self):
        parsed = json.loads(render_bytes(sample_report()))
        self.assertEqual(parsed["schema"], "webcheck-report/1.0")


class HtmlReport(unittest.TestCase):
    """Standalone HTML: all sections, escaped data, no external assets."""

    def setUp(self):
        self.html = render_html(sample_report())

    def test_required_sections_present(self):
        for needle in (
            "WebCheck Report",
            "Overall assessment",
            "Availability",
            "HTTP security headers",
            "DNS information",
            "Request history",
            "Assessment limitations",
            "Evidence",
            "Impact",
            "Remediation",
            "76 / 95",
        ):
            with self.subTest(needle=needle):
                self.assertIn(needle, self.html)

    def test_self_contained_no_external_assets(self):
        lowered = self.html.lower()
        self.assertNotIn("<script", lowered)
        self.assertNotIn('src="http', lowered)
        self.assertNotIn('href="http', lowered)
        self.assertNotIn("@import", lowered)
        self.assertIn('name="viewport"', self.html)

    def test_escapes_hostile_content(self):
        report = sample_report()
        report["url"] = "https://example.test/<script>alert(1)</script>"
        report["findings"][0]["evidence"] = "<img src=x onerror=alert(1)>"
        html = render_html(report)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertNotIn("<img src=x", html)
        self.assertIn("&lt;script&gt;", html)

    def test_unrated_score_shown_when_none(self):
        report = sample_report()
        report["score"] = None
        self.assertIn("Unrated", render_html(report))

    def test_severity_counts_reflect_findings(self):
        # One Low finding in the fixture.
        self.assertIn("1 Low", self.html)

    def test_performance_rendered_once_and_tls_hops_distinguishable(self):
        report = sample_report()
        report["findings"] = report["findings"] + [
            {
                "id": "performance",
                "title": "Performance",
                "category": "Performance",
                "severity": "Informational",
                "state": "info",
                "confidence": "high",
                "description": "Observed timings.",
                "evidence": "DNS 0.01s",
                "impact": "",
                "remediation": "",
            },
            {
                "id": "verified-tls0",
                "title": "Verified TLS",
                "category": "TLS",
                "severity": "Informational",
                "state": "pass",
                "confidence": "high",
                "description": "Chain accepted.",
                "evidence": "TLSv1.3 · 60 days left · 2027-02-01 · https://a.test/",
                "impact": "",
                "remediation": "",
            },
            {
                "id": "verified-tls1",
                "title": "Verified TLS",
                "category": "TLS",
                "severity": "Informational",
                "state": "pass",
                "confidence": "high",
                "description": "Chain accepted.",
                "evidence": "TLSv1.3 · 60 days left · 2027-02-01 · https://a.test/next",
                "impact": "",
                "remediation": "",
            },
        ]
        html = render_html(report)
        self.assertEqual(html.count("<h3>Performance</h3>"), 1)
        self.assertEqual(html.count("<h3>Verified TLS</h3>"), 2)
        self.assertIn("https://a.test/", html)
        self.assertIn("https://a.test/next", html)
        # Two hop cards must not be byte-identical after the title.
        self.assertNotEqual(
            html.count("TLSv1.3 · 60 days left · 2027-02-01 · https://a.test/"),
            html.count("TLSv1.3 · 60 days left · 2027-02-01 · https://a.test/next"),
        )

    def test_performance_section_omitted_without_performance_findings(self):
        html = render_html(sample_report())
        self.assertNotIn("Performance measurements", html)


class PdfReport(unittest.TestCase):
    """PDF stays maintainable: valid file, real text extraction."""

    def test_pdf_header_and_text(self):
        data = render_pdf(sample_report())
        self.assertTrue(data.startswith(b"%PDF"), data[:8])
        reader = PdfReader(BytesIO(data))
        text = "\n".join(page.extract_text() or "" for page in reader.pages)
        self.assertIn("Website assessment", text)
        self.assertIn("example.test", text)
        self.assertIn("Availability", text)

    def test_pdf_includes_impact_and_remediation(self):
        data = render_pdf(sample_report())
        reader = PdfReader(BytesIO(data))
        text = "\n".join(page.extract_text() or "" for page in reader.pages)
        self.assertIn("Action: Restrict script and default sources.", text)

    def test_pdf_labels_and_includes_limitations(self):
        data = render_pdf(sample_report())
        reader = PdfReader(BytesIO(data))
        text = "\n".join(page.extract_text() or "" for page in reader.pages)
        self.assertIn("ASSESSMENT LIMITATIONS", text)
        self.assertIn("Not a certification", text)


if __name__ == "__main__":
    unittest.main()
