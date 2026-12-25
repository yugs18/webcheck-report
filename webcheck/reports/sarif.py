"""SARIF 2.1.0 serialization for WebCheck assessment reports."""

from __future__ import annotations

import hashlib
import json
import re
from urllib.parse import urlsplit

from webcheck import tool_version

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA_URI = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/"
    "schemas/sarif-schema-2.1.0.json"
)
_TOOL_URI = "https://github.com/yugs18/webcheck-report"

_LEVELS = {
    "Critical": "error",
    "High": "error",
    "Medium": "warning",
    "Low": "note",
    "Informational": "note",
}


def _kind_for_state(state: str) -> str:
    """Map WebCheck state values to SARIF result kinds."""
    if state == "pass":
        return "pass"
    if state == "fail":
        return "fail"
    if state == "warning":
        return "review"
    if state == "info":
        return "informational"
    raise ValueError(f"unsupported state {state!r}")


def _text(finding: dict, key: str, index: int, *, required: bool = False) -> str | None:
    """Read a text property, rejecting malformed strings before serialization."""
    value = finding.get(key)
    if value is None and not required:
        return None
    if not isinstance(value, str) or (required and not value.strip()):
        requirement = "a non-empty string" if required else "a string or null"
        raise ValueError(f"finding {index} field {key!r} must be {requirement}")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as error:
        raise ValueError(
            f"finding {index} field {key!r} is not valid Unicode"
        ) from error
    return value


def _target_uri(report: dict) -> str | None:
    """Return the assessed HTTP(S) URL for SARIF's analysisTarget, if present."""
    value = report.get("url")
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("report field 'url' must be a string or null")
    try:
        value.encode("utf-8")
        parsed = urlsplit(value)
        _ = parsed.port
    except (UnicodeEncodeError, ValueError) as error:
        raise ValueError("report field 'url' must be a valid HTTP(S) URI") from error
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise ValueError("report field 'url' must be a valid HTTP(S) URI")
    return value


def _rule_id(title: str) -> str:
    """Build a stable, collision-resistant ID from a stable check title."""
    slug = re.sub(r"[^a-z0-9]+", "-", title.casefold()).strip("-")[:72].rstrip("-")
    digest = hashlib.sha256(title.encode("utf-8")).hexdigest()[:12]
    return f"webcheck/{slug or 'finding'}-{digest}"


def _finding_parts(finding: object, index: int, target_uri: str | None):
    if not isinstance(finding, dict):
        raise ValueError(f"finding {index} must be an object")

    title = _text(finding, "title", index, required=True)
    severity = _text(finding, "severity", index, required=True)
    assert title is not None and severity is not None
    try:
        level = _LEVELS[severity]
    except KeyError as error:
        raise ValueError(
            f"finding {index} has unsupported severity {severity!r}"
        ) from error

    fields = {
        key: _text(finding, key, index)
        for key in (
            "id",
            "category",
            "state",
            "confidence",
            "description",
            "evidence",
            "impact",
            "remediation",
        )
    }
    state = fields["state"]

    rule_id = _rule_id(title)
    message_text = fields["evidence"] or fields["description"] or title
    result = {
        "ruleId": rule_id,
        "level": level,
        "message": {"text": message_text},
    }
    if state is not None:
        try:
            result["kind"] = _kind_for_state(state)
        except ValueError as error:
            raise ValueError(
                f"finding {index} has unsupported state {state!r}"
            ) from error
    if target_uri is not None:
        result["analysisTarget"] = {"uri": target_uri}

    properties = {
        ("findingId" if key == "id" else key): value
        for key, value in fields.items()
        if value is not None
    }
    properties["severity"] = severity
    result["properties"] = {"webcheck": properties}

    rule = {
        "id": rule_id,
        "name": title,
        "shortDescription": {"text": title},
    }
    if fields["description"]:
        rule["fullDescription"] = {"text": fields["description"]}
    if fields["remediation"]:
        rule["help"] = {"text": fields["remediation"]}

    return rule_id, rule, result


def document(report: dict) -> dict:
    """Return a SARIF 2.1.0 document for a WebCheck report dictionary."""
    if not isinstance(report, dict):
        raise ValueError("report must be an object")
    findings = report.get("findings", [])
    if not isinstance(findings, list):
        raise ValueError("report field 'findings' must be an array")
    target_uri = _target_uri(report)

    rules: dict[str, dict] = {}
    descriptions: dict[str, set[str]] = {}
    remediations: dict[str, set[str]] = {}
    results = []
    for index, finding in enumerate(findings):
        rule_id, rule, result = _finding_parts(finding, index, target_uri)
        rules.setdefault(
            rule_id,
            {
                "id": rule["id"],
                "name": rule["name"],
                "shortDescription": rule["shortDescription"],
            },
        )
        if description := rule.get("fullDescription", {}).get("text"):
            descriptions.setdefault(rule_id, set()).add(description)
        if remediation := rule.get("help", {}).get("text"):
            remediations.setdefault(rule_id, set()).add(remediation)
        results.append(result)

    ordered_rule_ids = sorted(rules)
    for rule_id in ordered_rule_ids:
        if descriptions.get(rule_id):
            rules[rule_id]["fullDescription"] = {
                "text": "\n\n".join(sorted(descriptions[rule_id]))
            }
        if remediations.get(rule_id):
            rules[rule_id]["help"] = {
                "text": "\n\n".join(sorted(remediations[rule_id]))
            }
    rule_indexes = {rule_id: index for index, rule_id in enumerate(ordered_rule_ids)}
    for result in results:
        result["ruleIndex"] = rule_indexes[result["ruleId"]]
    results.sort(
        key=lambda item: (
            item["ruleId"],
            json.dumps(item, ensure_ascii=False, sort_keys=True),
        )
    )

    driver = {
        "name": "WebCheck Report",
        "version": tool_version(),
        "informationUri": _TOOL_URI,
        "rules": [rules[rule_id] for rule_id in ordered_rule_ids],
    }
    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {"driver": driver},
                "results": results,
            }
        ],
    }


def render_bytes(report: dict) -> str:
    """Serialize SARIF as deterministic, indented UTF-8 JSON plus newline."""
    return (
        json.dumps(document(report), ensure_ascii=False, indent=2, sort_keys=True)
        + "\n"
    )


__all__ = ["SARIF_SCHEMA_URI", "SARIF_VERSION", "document", "render_bytes"]
