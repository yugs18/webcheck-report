"""TLS certificate and HTTPS-upgrade findings."""

from __future__ import annotations

from ..models import Finding, make_finding


def tls_row(tls_data: dict, hop: int) -> Finding:
    """Verified-chain row for one redirect hop (id carries the hop number)."""
    soon = tls_data["days"] < 30
    return make_finding(
        "Verified TLS",
        (
            f"{tls_data['protocol']} · {tls_data['days']} days left · "
            f"{tls_data['expires']}"
        ),
        "Renew and verify the new chain." if soon else "",
        severity="Medium" if soon else "Informational",
        state="warning" if soon else "pass",
        suffix=str(hop),
    )


def upgrade_row(status: int) -> Finding:
    """Recorded when an HTTP hop redirected to HTTPS."""
    return make_finding("HTTPS upgrade", f"HTTP {status} to HTTPS")
