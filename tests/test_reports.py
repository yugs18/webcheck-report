"""Report rendering and persistence: JSON schema, HTML layout, PDF output."""

import json
import re
import tempfile
import unittest
from datetime import datetime
from io import BytesIO
from pathlib import Path
from unittest.mock import patch

from pypdf import PdfReader

from webcheck.reports import write
from webcheck.reports.html import render as render_html
from webcheck.reports.json import document, render_bytes, save
from webcheck.reports.pdf import render as render_pdf
from webcheck.scanner import assess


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


def generated_report(error: str | None = None) -> dict:
    """Build a scanner report through the real orchestration with stubbed I/O."""
    url = "http://example.test/"

    def check_url(request_url, timeout, probe=None, **kwargs):
        if error is not None:
            return {
                "url": request_url,
                "status_code": None,
                "headers": {},
                "elapsed_seconds": 0.01,
                "error": error,
            }
        if request_url == url:
            probe.html = (
                "<html lang='en'><head><title>Example</title>"
                "<meta name='viewport' content='width=device-width'>"
                "</head><body><h1>Example</h1></body></html>"
            )
            probe.headers["content-type"] = "text/html"
            record = {
                "type": "A",
                "name": "example.test.",
                "ttl": 60,
                "value": "93.184.216.34",
            }
            probe.data.update(
                {
                    "dns": [record],
                    "dns_seconds": 0.01,
                    "tcp_seconds": 0.02,
                    "request_to_headers_seconds": 0.03,
                    "sample_seconds": 0.001,
                    "sample_bytes": len(probe.html.encode("utf-8")),
                    "truncated": False,
                    "response": {
                        "content-type": "text/html",
                        "content-length": str(len(probe.html.encode("utf-8"))),
                    },
                }
            )
            return {
                "url": request_url,
                "status_code": 200,
                "headers": {},
                "elapsed_seconds": 0.1,
                "error": None,
            }
        return {
            "url": request_url,
            "status_code": 404,
            "headers": {},
            "elapsed_seconds": 0.01,
            "error": None,
        }

    with patch("webcheck.scanner.check_url", side_effect=check_url):
        return assess(url)


def _schema_errors(instance, schema, root, path="$", resolving=()):
    """Validate the schema keywords used by WebCheck's published schema."""
    reference = schema.get("$ref")
    if reference:
        if reference in resolving:
            return [f"{path}: recursive schema reference"]
        target = root
        for part in reference.removeprefix("#/").split("/"):
            target = target[part.replace("~1", "/").replace("~0", "~")]
        return _schema_errors(instance, target, root, path, (*resolving, reference))

    if "oneOf" in schema:
        matches = sum(
            not _schema_errors(instance, branch, root, path, resolving)
            for branch in schema["oneOf"]
        )
        if matches != 1:
            return [f"{path}: expected exactly one matching schema"]

    expected_type = schema.get("type")
    if expected_type is not None:
        expected_types = (
            [expected_type] if isinstance(expected_type, str) else expected_type
        )

        def matches_type(type_name):
            if type_name == "object":
                return isinstance(instance, dict)
            if type_name == "array":
                return isinstance(instance, list)
            if type_name == "string":
                return isinstance(instance, str)
            if type_name == "integer":
                return isinstance(instance, int) and not isinstance(instance, bool)
            if type_name == "number":
                return isinstance(instance, (int, float)) and not isinstance(
                    instance, bool
                )
            if type_name == "boolean":
                return isinstance(instance, bool)
            if type_name == "null":
                return instance is None
            raise AssertionError(f"Unsupported schema type: {type_name}")

        if not any(matches_type(type_name) for type_name in expected_types):
            return [f"{path}: expected {expected_types}"]

    errors = []
    if "const" in schema and instance != schema["const"]:
        errors.append(f"{path}: does not match const")
    if "enum" in schema and instance not in schema["enum"]:
        errors.append(f"{path}: does not match enum")
    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in schema and instance < schema["minimum"]:
            errors.append(f"{path}: below minimum")
        if "maximum" in schema and instance > schema["maximum"]:
            errors.append(f"{path}: above maximum")
    if isinstance(instance, str):
        if "maxLength" in schema and len(instance) > schema["maxLength"]:
            errors.append(f"{path}: above maxLength")
        if schema.get("format") == "date-time":
            try:
                parsed = datetime.fromisoformat(instance.replace("Z", "+00:00"))
                if parsed.tzinfo is None:
                    raise ValueError
            except ValueError:
                errors.append(f"{path}: invalid date-time")
    if isinstance(instance, dict):
        for key in schema.get("required", []):
            if key not in instance:
                errors.append(f"{path}: missing {key}")
        properties = schema.get("properties", {})
        for key, property_schema in properties.items():
            if key in instance:
                errors.extend(
                    _schema_errors(
                        instance[key], property_schema, root, f"{path}.{key}", resolving
                    )
                )
        additional = schema.get("additionalProperties", True)
        for key in instance.keys() - properties.keys():
            if additional is False:
                errors.append(f"{path}: unexpected property {key}")
            elif isinstance(additional, dict):
                errors.extend(
                    _schema_errors(
                        instance[key], additional, root, f"{path}.{key}", resolving
                    )
                )
    if isinstance(instance, list) and "items" in schema:
        for index, item in enumerate(instance):
            errors.extend(
                _schema_errors(
                    item, schema["items"], root, f"{path}[{index}]", resolving
                )
            )
    return errors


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


class AtomicReportWrites(unittest.TestCase):
    def test_failed_replacement_preserves_existing_html_and_pdf(self):
        for fmt in ("html", "pdf"):
            with self.subTest(fmt=fmt), tempfile.TemporaryDirectory() as temp_dir:
                output_path = Path(temp_dir) / f"report.{fmt}"
                previous_content = b"previous report contents"
                output_path.write_bytes(previous_content)
                with patch(
                    "webcheck.reports.os.replace",
                    side_effect=OSError("simulated replacement failure"),
                ):
                    with self.assertRaisesRegex(
                        OSError, "simulated replacement failure"
                    ):
                        write(fmt, sample_report(), output_path)
                self.assertEqual(output_path.read_bytes(), previous_content)
                self.assertEqual(
                    list(Path(temp_dir).glob(f".{output_path.name}.*.tmp")), []
                )


class JsonSchema(unittest.TestCase):
    """The versioned document carries metadata, findings and measurements."""

    @classmethod
    def setUpClass(cls):
        schema_path = (
            Path(__file__).resolve().parents[1]
            / "schemas"
            / "webcheck-report-1.0.schema.json"
        )
        cls.schema = json.loads(schema_path.read_text(encoding="utf-8"))

    def test_generated_success_and_failure_reports_match_json_schema(self):
        for report in (
            generated_report(),
            generated_report("DNS timeout"),
            sample_report(),
        ):
            with self.subTest(score=report["score"]):
                errors = _schema_errors(document(report), self.schema, self.schema)
                self.assertEqual(errors, [])

    def test_json_schema_rejects_out_of_range_score(self):
        report = document(generated_report())
        report["score"] = 96
        self.assertTrue(_schema_errors(report, self.schema, self.schema))

    def test_documented_json_example_matches_schema(self):
        docs_path = Path(__file__).resolve().parents[1] / "docs" / "JSON_SCHEMA.md"
        docs = docs_path.read_text(encoding="utf-8")
        match = re.search(r"```json\n(.*?)\n```", docs, flags=re.DOTALL)
        self.assertIsNotNone(match)
        example = json.loads(match.group(1))
        self.assertEqual(_schema_errors(example, self.schema, self.schema), [])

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
