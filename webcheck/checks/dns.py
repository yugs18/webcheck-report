"""DNS measurement summary for the report's target-information section."""

from __future__ import annotations


def dns_summary(probe_data: dict) -> dict:
    """Summarize the observed DNS evidence for JSON/HTML reports.

    Public scans carry raw A/AAAA/CNAME records collected by the strict
    resolver; local scans carry ``dns_mode="loopback"`` and a lookup time
    only. Nothing is invented when the resolver returned no records.
    """
    records = probe_data.get("dns", [])
    counts: dict[str, int] = {}
    for record in records:
        counts[record["type"]] = counts.get(record["type"], 0) + 1
    return {
        "mode": probe_data.get("dns_mode", "public"),
        "seconds": probe_data.get("dns_seconds"),
        "record_counts": counts,
        "records": records,
    }
