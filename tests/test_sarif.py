"""SARIF 2.1.0 mapping, schema conformance, persistence, and CLI export."""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from jsonschema import Draft4Validator, FormatChecker

from webcheck import tool_version
from webcheck.cli import main
from webcheck.reports import FORMATS, extension, render, write
from webcheck.reports.sarif import SARIF_SCHEMA_URI, document, render_bytes
from webcheck.scanner import assess

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = ROOT / "schemas" / "sarif-schema-2.1.0.json"
SCHEMA_SHA256 = "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e"
SEVERITY_LEVELS = {
    "Critical": "error",
    "High": "error",
    "Medium": "warning",
    "Low": "note",
    "Informational": "note",
}


def finding(
    title: str,
    severity: str,
    *,
    state: str | None = "warning",
    finding_id: str | None = None,
    description: str | None = "Check description.",
    evidence: str | None = "Observed evidence.",
    impact: str | None = "Potential impact.",
    remediation: str | None = "Suggested remediation.",
) -> dict:
    """Build one report finding with selectable optional fields."""
    fields = {
        "title": title,
        "severity": severity,
        "state": state,
        "id": finding_id,
        "description": description,
        "evidence": evidence,
        "impact": impact,
        "remediation": remediation,
        "category": "Headers",
        "confidence": "high",
    }
    return {key: value for key, value in fields.items() if value is not None}


def report(findings: list[dict], url: str | None = "https://example.test/") -> dict:
    data = {"findings": findings}
    if url is not None:
        data["url"] = url
    return data


def generated_scan_report() -> dict:
    """Generate a real scanner report while stubbing all network I/O."""
    url = "http://example.test/"

    def check_url(request_url, _timeout, probe=None, **_kwargs):
        if request_url != url:
            return {
                "url": request_url,
                "status_code": 404,
                "headers": {},
                "elapsed_seconds": 0.01,
                "error": None,
            }
        probe.html = (
            "<html lang='en'><head><title>Example</title>"
            "<meta name='viewport' content='width=device-width'>"
            "</head><body><h1>Example</h1></body></html>"
        )
        probe.headers["content-type"] = "text/html"
        probe.data.update(
            {
                "dns": [],
                "dns_seconds": 0.01,
                "tcp_seconds": 0.02,
                "request_to_headers_seconds": 0.03,
                "sample_seconds": 0.001,
                "sample_bytes": len(probe.html.encode("utf-8")),
                "truncated": False,
                "response": {"content-type": "text/html"},
            }
        )
        return {
            "url": request_url,
            "status_code": 200,
            "headers": {},
            "elapsed_seconds": 0.1,
            "error": None,
        }

    with patch("webcheck.scanner.check_url", side_effect=check_url):
        return assess(url)


class SarifSchema(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        schema_bytes = SCHEMA_PATH.read_bytes()
        if hashlib.sha256(schema_bytes).hexdigest() != SCHEMA_SHA256:
            raise AssertionError("vendored OASIS SARIF schema checksum changed")
        cls.schema = json.loads(schema_bytes)
        Draft4Validator.check_schema(cls.schema)
        cls.validator = Draft4Validator(
            cls.schema,
            format_checker=FormatChecker(),
        )

    def assert_valid_sarif(self, value):
        self.validator.validate(value)

    def test_schema_uri_version_and_tool_metadata(self):
        sarif = document(
            report([finding("Availability", "Informational", state="pass")])
        )
        self.assertEqual(sarif["$schema"], SARIF_SCHEMA_URI)
        self.assertEqual(sarif["version"], "2.1.0")
        driver = sarif["runs"][0]["tool"]["driver"]
        self.assertEqual(driver["name"], "WebCheck Report")
        self.assertEqual(driver["version"], tool_version())
        self.assertEqual(
            driver["informationUri"], "https://github.com/yugs18/webcheck-report"
        )
        self.assert_valid_sarif(sarif)

    def test_generated_scanner_report_matches_official_schema(self):
        sarif = document(generated_scan_report())
        self.assertTrue(sarif["runs"][0]["results"])
        self.assert_valid_sarif(sarif)

    def test_every_webcheck_severity_maps_to_required_sarif_level(self):
        findings = [
            finding(f"Check {severity}", severity) for severity in SEVERITY_LEVELS
        ]
        sarif = document(report(findings))
        results = sarif["runs"][0]["results"]
        actual = {
            result["properties"]["webcheck"]["severity"]: result["level"]
            for result in results
        }
        self.assertEqual(actual, SEVERITY_LEVELS)
        self.assert_valid_sarif(sarif)

    def test_multiple_findings_have_stable_rule_ids_and_deduplicated_rules(self):
        sarif = document(
            report(
                [
                    finding("Verified TLS", "Medium", finding_id="verified-tls0"),
                    finding(
                        "Verified TLS", "Informational", finding_id="verified-tls1"
                    ),
                    finding("Transport", "High", finding_id="transport"),
                ]
            )
        )
        run = sarif["runs"][0]
        results = run["results"]
        tls_results = [
            item
            for item in results
            if item["properties"]["webcheck"]
            .get("findingId", "")
            .startswith("verified-tls")
        ]
        self.assertEqual(len(run["tool"]["driver"]["rules"]), 2)
        self.assertEqual(len(results), 3)
        self.assertEqual(len({item["ruleId"] for item in tls_results}), 1)
        self.assertEqual({item["level"] for item in tls_results}, {"warning", "note"})
        self.assertEqual(len({item["ruleIndex"] for item in tls_results}), 1)
        self.assertTrue(all(item["kind"] == "review" for item in tls_results))
        self.assert_valid_sarif(sarif)

    def test_empty_findings_are_valid(self):
        sarif = document(report([]))
        run = sarif["runs"][0]
        self.assertEqual(run["results"], [])
        self.assertEqual(run["tool"]["driver"]["rules"], [])
        self.assert_valid_sarif(sarif)

    def test_missing_optional_finding_fields_are_omitted_safely(self):
        sarif = document(report([{"title": "Simple check", "severity": "Low"}]))
        result = sarif["runs"][0]["results"][0]
        self.assertEqual(result["message"], {"text": "Simple check"})
        self.assertNotIn("kind", result)
        self.assertEqual(result["properties"]["webcheck"], {"severity": "Low"})
        self.assert_valid_sarif(sarif)

    def test_description_evidence_impact_and_remediation_are_preserved(self):
        source = finding("CSP", "High", finding_id="csp")
        result = document(report([source]))["runs"][0]["results"][0]
        webcheck = result["properties"]["webcheck"]
        rule = document(report([source]))["runs"][0]["tool"]["driver"]["rules"][0]
        self.assertEqual(result["message"]["text"], source["evidence"])
        self.assertEqual(rule["fullDescription"]["text"], source["description"])
        self.assertEqual(rule["help"]["text"], source["remediation"])
        self.assertEqual(webcheck["impact"], source["impact"])
        self.assertEqual(webcheck["findingId"], source["id"])

    def test_json_escaping_round_trips_untrusted_finding_text(self):
        text = 'quote " <script>alert(1)</script>\nline two'
        encoded = render_bytes(
            report([finding(text, "Low", evidence=text, description=text)])
        )
        parsed = json.loads(encoded)
        result = parsed["runs"][0]["results"][0]
        self.assertEqual(result["message"]["text"], text)
        self.assertIn("\\nline two", encoded)
        self.assertIn('\\"', encoded)
        self.assert_valid_sarif(parsed)

    def test_output_is_deterministic(self):
        first = report(
            [
                finding("Cookies", "Low", finding_id="cookies"),
                finding("Headers", "Medium", finding_id="headers"),
            ]
        )
        second = report(list(reversed(first["findings"])))
        self.assertEqual(render_bytes(first), render_bytes(second))

    def test_rule_ids_remain_distinct_when_titles_share_a_slug(self):
        sarif = document(
            report(
                [
                    finding("CSP-Policy", "Low"),
                    finding("CSP Policy", "Low"),
                ]
            )
        )
        rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        self.assertEqual(len(rules), 2)
        self.assertEqual(len({rule["id"] for rule in rules}), 2)
        self.assert_valid_sarif(sarif)

    def test_report_target_is_recorded_without_fabricating_source_locations(self):
        sarif = document(report([finding("Availability", "Informational")]))
        result = sarif["runs"][0]["results"][0]
        self.assertEqual(result["analysisTarget"], {"uri": "https://example.test/"})
        self.assertNotIn("locations", result)
        self.assert_valid_sarif(sarif)

    def test_invalid_severity_state_and_target_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "unsupported severity"):
            document(report([finding("Unknown", "Severe")]))
        with self.assertRaisesRegex(ValueError, "unsupported state"):
            document(report([finding("Unknown", "Low", state="other")]))
        with self.assertRaisesRegex(ValueError, r"HTTP\(S\) URI"):
            document(report([], url="javascript:alert(1)"))
        with self.assertRaisesRegex(ValueError, r"HTTP\(S\) URI"):
            document(report([], url="https://user:password@example.test/"))

    def test_report_writer_uses_atomic_replacement(self):
        source = report([finding("Availability", "Informational", state="pass")])
        with tempfile.TemporaryDirectory() as temp_dir:
            destination = Path(temp_dir) / "report.sarif"
            write("sarif", source, destination)
            previous = destination.read_bytes()
            self.assertEqual(previous, render("sarif", source))
            with patch(
                "webcheck.reports.os.replace",
                side_effect=OSError("simulated replacement failure"),
            ):
                with self.assertRaisesRegex(OSError, "simulated replacement failure"):
                    write("sarif", source, destination)
            self.assertEqual(destination.read_bytes(), previous)
            self.assertEqual(list(Path(temp_dir).glob(".report.sarif.*.tmp")), [])

    def test_cli_accepts_sarif_and_writes_to_requested_destination(self):
        source = {
            "url": "https://example.test/",
            "findings": [
                finding(
                    "Availability",
                    "Informational",
                    state="pass",
                    finding_id="availability",
                )
            ],
        }
        with tempfile.TemporaryDirectory() as temp_dir:
            destination = Path(temp_dir) / "custom.sarif"
            with (
                patch("webcheck.cli.assess", return_value=source),
                redirect_stdout(StringIO()),
                redirect_stderr(StringIO()),
            ):
                code = main(
                    [
                        "scan",
                        "https://example.test/",
                        "--format",
                        "sarif",
                        "--output",
                        str(destination),
                    ]
                )
            parsed = json.loads(destination.read_text(encoding="utf-8"))
        self.assertEqual(code, 0)
        self.assert_valid_sarif(parsed)

    def test_cli_uses_sarif_extension_for_default_destination(self):
        source = {
            "url": "https://example.test/",
            "findings": [
                finding(
                    "Availability",
                    "Informational",
                    state="pass",
                    finding_id="availability",
                )
            ],
        }
        with tempfile.TemporaryDirectory() as temp_dir:
            previous = Path.cwd()
            try:
                Path(temp_dir).mkdir(exist_ok=True)
                import os

                os.chdir(temp_dir)
                with (
                    patch("webcheck.cli.assess", return_value=source),
                    redirect_stdout(StringIO()),
                    redirect_stderr(StringIO()),
                ):
                    code = main(["scan", "https://example.test/", "--format", "sarif"])
                destination = Path("reports/example.test-report.sarif")
                parsed = json.loads(destination.read_text(encoding="utf-8"))
            finally:
                os.chdir(previous)
        self.assertEqual(code, 0)
        self.assert_valid_sarif(parsed)

    def test_sarif_is_additive_to_existing_formats(self):
        self.assertEqual(FORMATS, ("html", "json", "pdf", "sarif"))
        self.assertEqual(extension("html"), ".html")
        self.assertEqual(extension("json"), ".json")
        self.assertEqual(extension("pdf"), ".pdf")
        self.assertEqual(extension("sarif"), ".sarif")


if __name__ == "__main__":
    unittest.main()
