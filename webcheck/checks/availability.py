"""Availability, transport, and observed performance findings."""

from __future__ import annotations

from ..models import Finding, make_finding


def availability_row(
    status: int | None, problem: str, elapsed: float, ok: bool
) -> Finding:
    """One row describing whether the target answered at all."""
    if not ok:
        return make_finding(
            "Availability",
            problem or (f"HTTP {status}" if status else "No response"),
            "Check DNS, certificates, redirect policy and server logs. "
            "A blocked scan does not establish downtime.",
            severity=(
                "High"
                if problem.startswith("TLS") or (status or 0) >= 500
                else "Medium"
            ),
            state="fail",
        )
    return make_finding("Availability", f"HTTP {status} in {elapsed} s")


def transport_row(final_url: str, local_mode: bool) -> Finding | None:
    """Plaintext-HTTP observation for the final URL, if applicable."""
    if not final_url.startswith("http:"):
        return None
    if local_mode:
        # Loopback HTTP is the normal development configuration: the traffic
        # never leaves this host, so it is an observation, not a weakness.
        return make_finding(
            "Transport",
            "Loopback HTTP — traffic stays on this host",
            severity="Informational",
            state="info",
        )
    return make_finding(
        "Transport",
        "Final page used plaintext HTTP",
        "Use verified HTTPS and redirect plaintext traffic.",
        severity="High",
        state="fail",
    )


def performance_row(probe_data: dict) -> Finding:
    """Observed per-phase timings — measurements only, never estimates."""
    timing = []
    for label, data_key in (
        ("DNS", "dns_seconds"),
        ("connect", "tcp_seconds"),
        ("TLS", "tls_seconds"),
        ("first byte", "request_to_headers_seconds"),
        ("body read", "sample_seconds"),
    ):
        if data_key in probe_data:
            timing.append(f"{label} {probe_data[data_key]}s")
    response_meta = probe_data.get("response", {})
    if response_meta.get("content-encoding"):
        timing.append(f"compression {response_meta['content-encoding']}")
    if response_meta.get("cache-control"):
        timing.append(f"Cache-Control {response_meta['cache-control'][:40]}")
    if probe_data.get("sample_bytes") is not None:
        timing.append(f"sample {probe_data['sample_bytes']} bytes")
    return make_finding(
        "Performance",
        " · ".join(timing) if timing else "Per-phase timings not instrumented",
        severity="Informational",
        state="info",
    )
