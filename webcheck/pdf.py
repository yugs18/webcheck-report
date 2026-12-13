"""Fixed-layout text drawing, no markup evaluation or URL fetching."""

import textwrap
from io import BytesIO

from reportlab.lib.colors import HexColor
from reportlab.lib.utils import ImageReader
from reportlab.pdfbase.pdfmetrics import stringWidth
from reportlab.pdfgen.canvas import Canvas


def render(report: dict, brand=None, summary=False) -> bytes:
    stream = BytesIO()
    c = Canvas(stream, pagesize=(595, 842))
    c.setTitle("Website health review")
    ink = "#152640"
    muted = "#445974"
    accent = getattr(brand, "color", "#008071")

    def line(x, y, s, size=10, color=ink, bold=False, width=500):
        font = "Helvetica-Bold" if bold else "Helvetica"
        s = " ".join(str(s).split()).encode("cp1252", "replace").decode("cp1252")
        measured = stringWidth(s, font, size)
        if measured > width:
            size *= width / measured
        c.setFont(font, size)
        c.setFillColor(HexColor(color))
        c.drawString(x, y, s)

    def start():
        c.setFillColor(HexColor(accent))
        c.rect(0, 832, 595, 10, fill=1, stroke=0)
        if getattr(brand, "logo", None):
            c.drawImage(
                ImageReader(BytesIO(bytes(brand.logo))),
                40,
                764,
                60,
                48,
                preserveAspectRatio=True,
            )
        line(
            110,
            793,
            getattr(brand, "name", "WebCheck Report"),
            15,
            bold=True,
            width=300,
        )
        line(110, 776, getattr(brand, "contact", ""), 9, muted, width=435)
        line(449, 793, "SITE REVIEW   /   %02d" % c.getPageNumber(), 9, muted, True)
        line(40, 29, getattr(brand, "footer", "For client review"), 9, muted, width=470)
        line(511, 29, "P. %02d" % c.getPageNumber(), 9, muted)

    start()
    line(40, 720, "Website health", 27, bold=True)
    line(40, 696, report["utc"] + "   /   UTC", 9, muted)
    score = report["score"]
    line(422, 720, f"{score} / 95" if score is not None else "Unrated", 20, ink, True)
    y = 666

    def write(s, bold=False, color=ink):
        nonlocal y
        for part in textwrap.wrap(s, 51):
            if y < 65:
                c.showPage()
                start()
                y = 733
            line(40, y, part, 10, color, bold)
            y -= 14

    write(report["url"], True)
    if "coverage" in report:
        write(
            f"Coverage {report['coverage']}%   /   Method v{report['version']}   /   {'Complete' if report['complete'] else 'Partial'}",
            True,
        )
    if summary:
        write("PRIORITY ACTIONS", True)
        for item in sorted(
            report["checks"],
            key=lambda r: ["Critical", "High", "Medium", "Low", "Informational"].index(
                r["severity"]
            ),
        ):
            if item["state"] in ("warning", "fail"):
                write(item["name"] + " · " + item["remediation"])
        write(report["limitations"], color=muted)
        c.save()
        return stream.getvalue()
    write("   /   ".join(f"{v} {k}" for k, v in report["summary"].items()), True)
    write(report["limitations"], color=muted)
    y -= 10
    write("REQUEST HISTORY", True)
    for hop in report["chain"]:
        write(
            f"{hop['status'] or 'Incomplete'}   /   {hop['seconds']} s   /   {hop['url']}"
        )
        write(
            f"DNS: {hop.get('dns_seconds', 'n/a')} s   /   {len(hop['dns'])} records (details in JSON)",
            color=muted,
        )
    y -= 20

    def heading():
        nonlocal y
        c.setFillColor(HexColor(ink))
        c.rect(40, y - 6, 515, 23, fill=1, stroke=0)
        for x, label in [(48, "CHECK"), (322, "RESULT"), (438, "SEVERITY")]:
            line(x, y, label, 9, "#ffffff", True)
        y -= 26

    if y < 175:
        c.showPage()
        start()
        y = 730
    heading()
    for row in report["checks"]:
        if y < 214:
            c.showPage()
            start()
            y = 730
            heading()
        line(40, y, row["name"], 11, ink, True)
        line(
            322,
            y,
            row["state"].upper(),
            9,
            {"fail": "#ad2839", "warning": "#955407", "pass": "#006657"}.get(
                row["state"], ink
            ),
            True,
        )
        line(438, y, row["severity"], 10, muted)
        y -= 16
        write(row["evidence"], color=muted)
        write(row["explanation"], color=muted)
        if row["remediation"]:
            write("Action: " + row["remediation"])
        y -= 14
    c.save()
    return stream.getvalue()
