"""Standalone HTML report rendering.

One self-contained static document: inline CSS only, no scripts, no
external assets, everything HTML-escaped. Opens offline, prints cleanly,
and works on desktop and mobile widths.
"""

from __future__ import annotations

import html
from datetime import UTC, datetime

from webcheck import tool_version

_SEVERITY_ORDER = ("Critical", "High", "Medium", "Low", "Informational")

_CATEGORY_SECTIONS = (
    ("Availability", "Availability"),
    ("TLS", "HTTPS and TLS"),
    ("Headers", "HTTP security headers"),
    ("Cookies", "Cookies"),
    ("HTML", "Website configuration"),
    ("Configuration", "Standard files and structure"),
)

_CSS = """
:root{--ink:#16233c;--muted:#5b6b85;--line:#e3e8f1;--bg:#f4f6fb;--card:#fff;
--green:#0a7a55;--amber:#9a6207;--red:#b02a3c;--info:#3d5a86;--accent:#008071}
*{box-sizing:border-box}
body{margin:0;font:15px/1.6 system-ui,-apple-system,"Segoe UI",sans-serif;
color:var(--ink);background:var(--bg)}
main{max-width:960px;margin:0 auto;padding:28px 18px 70px}
header.top{background:linear-gradient(135deg,#101e35,#1d3355);color:#fff;
border-radius:16px;padding:26px 26px 22px;margin-bottom:20px}
header.top .brand{font-size:13px;letter-spacing:.14em;text-transform:uppercase;
color:#8fd8c6;margin:0 0 8px}
header.top h1{margin:0 0 10px;font-size:24px;overflow-wrap:anywhere}
header.top p{margin:4px 0;color:#c9d6ea;font-size:14px;overflow-wrap:anywhere}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));
gap:14px;margin-bottom:20px}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;
padding:18px}
.card .label{font-size:12px;text-transform:uppercase;letter-spacing:.1em;
color:var(--muted);margin:0 0 6px}
.card .value{font-size:30px;font-weight:700;margin:0}
.card .sub{font-size:13px;color:var(--muted);margin:6px 0 0}
.ok{color:var(--green)}.bad{color:var(--red)}.warn{color:var(--amber)}
.sev-list{display:flex;flex-wrap:wrap;gap:8px;margin-top:8px}
.sev-pill{font-size:13px;font-weight:600;padding:5px 12px;border-radius:999px;
background:#eef2fa;color:var(--info)}
.sev-pill.critical{background:#f8dfe4;color:#8d1b2d}
.sev-pill.high{background:#fde6e9;color:var(--red)}
.sev-pill.medium{background:#fdf0dc;color:var(--amber)}
.sev-pill.low{background:#fbf3d7;color:#7c6410}
section{background:var(--card);border:1px solid var(--line);border-radius:14px;
padding:22px;margin:16px 0}
section h2{margin:0 0 14px;font-size:18px}
section h3{font-size:15px;margin:0}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{text-align:left;padding:9px 10px;border-bottom:1px solid var(--line);
vertical-align:top;overflow-wrap:anywhere}
th{font-size:12px;text-transform:uppercase;letter-spacing:.08em;color:var(--muted)}
.finding{border:1px solid var(--line);border-left:5px solid var(--info);
border-radius:10px;padding:14px 16px;margin:12px 0;background:#fcfdff}
.finding[data-sev="Critical"]{border-left-color:#8d1b2d}
.finding[data-sev="High"]{border-left-color:var(--red)}
.finding[data-sev="Medium"]{border-left-color:var(--amber)}
.finding[data-sev="Low"]{border-left-color:#b59b1e}
.finding[data-sev="Informational"]{border-left-color:#9db4d4}
.f-head{display:flex;flex-wrap:wrap;gap:10px;align-items:center}
.badge{font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.06em;
padding:3px 9px;border-radius:999px;background:#eef2fa;color:var(--info)}
.badge.Critical{background:#f8dfe4;color:#8d1b2d}
.badge.High{background:#fde6e9;color:var(--red)}
.badge.Medium{background:#fdf0dc;color:var(--amber)}
.badge.Low{background:#fbf3d7;color:#7c6410}
.state{font-size:11px;font-weight:700;text-transform:uppercase;padding:3px 9px;
border-radius:999px}
.state.pass{background:#e2f8ef;color:var(--green)}
.state.warning{background:#fff3d8;color:var(--amber)}
.state.fail{background:#ffe7eb;color:var(--red)}
.state.info{background:#eef2fa;color:var(--info)}
.meta{font-size:12px;color:var(--muted)}
.finding p{margin:8px 0 0;font-size:14px}
.evidence{background:#f2f5fb;border-radius:8px;padding:9px 12px;
font-family:ui-monospace,Menlo,Consolas,monospace;font-size:13px;
overflow-wrap:anywhere}
.impact,.rem{padding-left:2px}
.k{font-weight:700;font-size:12px;text-transform:uppercase;letter-spacing:.06em;
color:var(--muted);display:block;margin-bottom:3px}
.muted{color:var(--muted)}
footer{color:var(--muted);font-size:13px;margin-top:22px;overflow-wrap:anywhere}
@media (max-width:640px){main{padding:16px 10px 50px}header.top{padding:20px 16px}
section{padding:16px 14px}.card .value{font-size:26px}}
@media print{body{background:#fff}header.top{background:#101e35!important;
-webkit-print-color-adjust:exact;print-color-adjust:exact}
section,header.top,.finding{break-inside:avoid;border-color:#c9d2e0}}
"""


def _esc(value) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def _finding_card(row: dict) -> str:
    severity = str(row.get("severity", "Informational"))
    state = str(row.get("state", "info"))
    category = str(row.get("category", ""))
    confidence = str(row.get("confidence", ""))
    meta = " · ".join(part for part in (category, confidence) if part)
    parts = [
        f'<article class="finding" data-sev="{_esc(severity)}">',
        '<div class="f-head">',
        f"<h3>{_esc(row.get('title', ''))}</h3>",
        f'<span class="badge {_esc(severity)}">{_esc(severity)}</span>',
        f'<span class="state {_esc(state)}">{_esc(state)}</span>',
        (f'<span class="meta">{_esc(meta)}</span>' if meta else ""),
        "</div>",
        f"<p>{_esc(row.get('description', ''))}</p>",
        f'<p class="evidence"><span class="k">Evidence</span>'
        f"{_esc(row.get('evidence', ''))}</p>",
    ]
    if row.get("impact") and state in ("warning", "fail"):
        parts.append(
            f'<p class="impact"><span class="k">Impact</span>{_esc(row["impact"])}</p>'
        )
    if row.get("remediation"):
        parts.append(
            f'<p class="rem"><span class="k">Remediation</span>'
            f"{_esc(row['remediation'])}</p>"
        )
    parts.append("</article>")
    return "".join(parts)


def render(report: dict) -> str:
    """Return a complete standalone HTML document for *report*."""
    esc = _esc
    findings = report.get("findings", [])
    score = report.get("score")
    score_text = f"{score} / 95" if score is not None else "Unrated"
    availability = next((f for f in findings if f["title"] == "Availability"), None)
    available = bool(availability and availability["state"] == "pass")
    availability_text = "PASS" if available else "FAIL"
    summary = report.get("summary", {})

    severity_counts = {
        sev: sum(f["severity"] == sev for f in findings) for sev in _SEVERITY_ORDER
    }
    sev_pills = "".join(
        f'<span class="sev-pill {sev.lower()}">{count} {esc(sev)}</span>'
        for sev, count in severity_counts.items()
    )
    state_chips = " ".join(
        f'<span class="badge">{count} {esc(state)}</span>'
        for state, count in summary.items()
    )

    # DNS block
    dns = report.get("dns", {})
    dns_counts = dns.get("record_counts", {})
    dns_rows = "".join(
        "<tr>"
        f"<td>{esc(r.get('type'))}</td>"
        f"<td>{esc(r.get('name'))}</td>"
        f"<td>{esc(r.get('ttl'))}</td>"
        f"<td>{esc(r.get('value'))}</td>"
        "</tr>"
        for r in dns.get("records", [])
    )
    if not dns_rows:
        dns_rows = (
            '<tr><td colspan="4" class="muted">No raw records captured '
            "(literal address, local mode, or lookup produced none).</td></tr>"
        )
    dns_seconds = dns.get("seconds")
    counts_text = ", ".join(f"{k}: {v}" for k, v in dns_counts.items()) or "none"
    dns_block = f"""
<section><h2>DNS information</h2>
<p class="muted">Mode: {esc(dns.get("mode"))} · lookup time:
{esc(f"{dns_seconds} s" if dns_seconds is not None else "n/a")} ·
counts: {esc(counts_text)}</p>
<table><tr><th>Type</th><th>Name</th><th>TTL</th><th>Value</th></tr>
{dns_rows}</table></section>"""

    # Request history
    chain_rows = "".join(
        "<tr>"
        f"<td>{esc(hop.get('status') or 'Incomplete')}</td>"
        f"<td>{esc(hop.get('seconds'))} s</td>"
        f"<td>{esc(hop.get('url'))}</td>"
        "</tr>"
        for hop in report.get("chain", [])
    )

    # Findings grouped into report sections
    sections_html = []
    used: set[str] = set()
    for category, heading in _CATEGORY_SECTIONS:
        rows = [f for f in findings if f.get("category") == category]
        if not rows:
            continue
        used.update(f["id"] for f in rows)
        cards = "".join(_finding_card(f) for f in rows)
        sections_html.append(f"<section><h2>{esc(heading)}</h2>{cards}</section>")
    # Performance findings get their own section below; keep them out of
    # "Other findings" so each finding is rendered exactly once.
    leftovers = [
        f
        for f in findings
        if f["id"] not in used and f.get("category") != "Performance"
    ]
    if leftovers:
        cards = "".join(_finding_card(f) for f in leftovers)
        sections_html.append(f"<section><h2>Other findings</h2>{cards}</section>")

    perf_cards = "".join(
        _finding_card(f)
        for f in findings
        if f.get("category") == "Performance"
    )
    perf_section = (
        f"""<section><h2>Performance measurements</h2>
<p class="muted">Measured from the scanner during this single assessment —
not browser or field data.</p>
{perf_cards}</section>"""
        if perf_cards
        else ""
    )

    generated = datetime.now(UTC).isoformat(timespec="seconds")
    mode = report.get("mode", "public")
    coverage = report.get("coverage", "?")
    complete = "Complete" if report.get("complete") else "Partial"
    url = str(report.get("url", ""))
    final = str(report.get("final", url))

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>WebCheck report · {esc(url)}</title>
<style>{_CSS}</style>
</head>
<body>
<main>
<header class="top">
<p class="brand">WebCheck Report</p>
<h1>{esc(url)}</h1>
<p>Final URL: {esc(final)}</p>
<p>Assessed {esc(report.get("utc"))} · version {esc(tool_version())} ·
{esc(mode)} target · coverage {esc(coverage)}% ({esc(complete)})</p>
</header>

<div class="cards">
<div class="card"><p class="label">Overall assessment</p>
<p class="value {"ok" if available else "bad"}">{esc(score_text)}</p>
<p class="sub">Maximum 95 — five points reserved for untested areas.</p></div>
<div class="card"><p class="label">Availability</p>
<p class="value {"ok" if available else "bad"}">{availability_text}</p>
<p class="sub">{esc((availability or {}).get("evidence", "No response"))}</p></div>
<div class="card"><p class="label">Security findings</p>
<div class="sev-list">{sev_pills}</div>
<p class="sub">{state_chips}</p></div>
</div>

{"".join(sections_html)}

{perf_section}

<section><h2>Request history</h2>
<table><tr><th>Status</th><th>Time</th><th>URL</th></tr>
{chain_rows}</table></section>

{dns_block}

<section><h2>Assessment limitations</h2>
<p class="muted">{esc(report.get("limitations"))}</p></section>

<footer>Generated by WebCheck Report {esc(tool_version())} · {esc(generated)} ·
authorized single-URL assessment · score maximum 95</footer>
</main>
</body>
</html>
"""


__all__ = ["render"]
