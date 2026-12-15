"""Self-contained HTML report rendering.

Everything is HTML-escaped, nothing is fetched, and no scripts run — the
output is a single static file that can be opened offline, printed to PDF
from the browser, or handed to a client. This is the CLI counterpart of the
dashboard's report view; both render the same report dict produced by
``webcheck.assessment.assess``.
"""

import html
from datetime import UTC, datetime


def render(report: dict) -> str:
    """Return a complete standalone HTML document for *report*."""
    esc = html.escape
    score = report.get("score")
    score_text = f"{score} / 95" if score is not None else "Unrated"
    summary = report.get("summary", {})
    chips = " ".join(
        f'<span class="chip {esc(state)}">{count} {esc(state)}</span>'
        for state, count in summary.items()
    )

    chain_rows = []
    for hop in report.get("chain", []):
        chain_rows.append(
            "<tr>"
            f"<td>{esc(str(hop.get('status') or 'Incomplete'))}</td>"
            f"<td>{esc(str(hop.get('seconds', '')))} s</td>"
            f"<td class='wrap'>{esc(str(hop.get('url', '')))}</td>"
            "</tr>"
        )

    finding_rows = []
    for row in report.get("checks", []):
        remediation = row.get("remediation") or ""
        category = row.get("category", "")
        confidence = row.get("confidence", "")
        meta = " · ".join(part for part in (category, confidence) if part)
        finding_rows.append(
            f'<article class="finding {esc(str(row.get("state", "")))}">'
            "<div>"
            f"<b>{esc(str(row.get('name', '')))}</b> "
            f'<span class="sev">{esc(str(row.get("severity", "")))}</span>'
            + (f" <span class='meta'>{esc(meta)}</span>" if meta else "")
            + f"<p class='evidence'>{esc(str(row.get('evidence', '')))}</p>"
            f"<p class='muted'>{esc(str(row.get('explanation', '')))}</p>"
            + (
                f"<p class='fix'>Action: {esc(remediation)}</p>"
                if remediation
                else ""
            )
            + "</div>"
            f'<span class="tag">{esc(str(row.get("state", "")))}</span>'
            "</article>"
        )

    generated = datetime.now(UTC).isoformat(timespec="seconds")
    mode = report.get("mode", "public")
    version = report.get("version", "?")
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
<style>
*{{box-sizing:border-box}}
body{{margin:0;font:14px/1.55 system-ui,sans-serif;background:#f4f6fa;color:#192543}}
main{{max-width:900px;margin:0 auto;padding:24px 16px 60px}}
header{{background:#101e35;color:#fff;border-radius:14px;padding:22px;margin-bottom:18px}}
header h1{{margin:0 0 6px;font-size:22px;overflow-wrap:anywhere}}
header p{{margin:3px 0;color:#c7d3e6;overflow-wrap:anywhere}}
.score{{font-size:30px;font-weight:700;color:#73ebcc}}
section{{background:#fff;border:1px solid #dfe5ef;border-radius:14px;padding:18px;margin:14px 0}}
h2{{margin:0 0 12px;font-size:17px}}
.chip{{display:inline-block;padding:4px 10px;border-radius:14px;font-size:12px;font-weight:600;background:#edf1fa;color:#425579;margin:2px 4px 2px 0}}
.chip.pass{{background:#e2f8ef;color:#06755a}}
.chip.warning{{background:#fff3d8;color:#855012}}
.chip.fail{{background:#ffe7eb;color:#a52338}}
table{{width:100%;border-collapse:collapse;font-size:13px}}
td,th{{text-align:left;padding:7px 8px;border-bottom:1px solid #eef1f6;vertical-align:top}}
.wrap{{overflow-wrap:anywhere}}
.finding{{display:flex;gap:12px;justify-content:space-between;align-items:flex-start;padding:13px 0;border-top:1px solid #eef1f6}}
.finding div{{flex:1;min-width:0}}
.finding p{{margin:4px 0 0}}
.evidence{{background:#f6f8fc;padding:6px 9px;border-radius:7px;overflow-wrap:anywhere}}
.muted{{color:#586982}}
.fix{{color:#855012}}
.sev{{font-size:12px;font-weight:700;color:#425579;text-transform:uppercase;letter-spacing:.5px}}
.meta{{font-size:12px;color:#586982}}
.tag{{white-space:nowrap;font-size:12px;font-weight:600;padding:4px 10px;border-radius:14px;background:#edf1fa;color:#425579}}
.finding.pass .tag{{background:#e2f8ef;color:#06755a}}
.finding.warning .tag{{background:#fff3d8;color:#855012}}
.finding.fail .tag{{background:#ffe7eb;color:#a52338}}
footer{{color:#586982;font-size:12px;margin-top:18px;overflow-wrap:anywhere}}
@media print{{body{{background:#fff}}section,header{{border-color:#bbb;break-inside:avoid}}}}
</style>
</head>
<body>
<main>
<header>
<h1>{esc(url)}</h1>
<p>Final: {esc(final)}</p>
<p>Assessed {esc(str(report.get('utc', '')))} · method v{esc(str(version))} · {esc(str(mode))} target</p>
<p class="score">{esc(score_text)}</p>
<p>Coverage {esc(str(coverage))}% · {esc(complete)}</p>
</header>
<section>
<h2>Summary</h2>
<div>{chips}</div>
</section>
<section>
<h2>Request history</h2>
<table>
<tr><th>Status</th><th>Time</th><th>URL</th></tr>
{''.join(chain_rows)}
</table>
</section>
<section>
<h2>Findings</h2>
{''.join(finding_rows)}
</section>
<section>
<h2>Assessment limitations</h2>
<p class="muted">{esc(str(report.get('limitations', '')))}</p>
</section>
<footer>Generated by WebCheck Report · {esc(generated)} · authorized single-URL assessment</footer>
</main>
</body>
</html>
"""
