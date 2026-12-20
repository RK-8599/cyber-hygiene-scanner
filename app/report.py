"""Generate reports on demand in memory; never serve a public report directory."""
from io import BytesIO
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen.canvas import Canvas
from textwrap import wrap


def pdf_report(result):
    output = BytesIO()
    canvas = Canvas(output, pagesize=A4)
    canvas.setTitle("Cyber Hygiene Assessment")
    y = 795

    def line(text, size=11, bold=False):
        nonlocal y
        for part in wrap(str(text), width=85 if size < 14 else 52) or [""]:
            if y < 55:
                canvas.showPage()
                y = 795
            canvas.setFont("Helvetica-Bold" if bold else "Helvetica", size)
            canvas.drawString(43, y, part)
            y -= size + 6

    line("Cyber Hygiene Assessment", 22, True)
    line(result["origin"], 12)
    line(f"HTTP response: {result['http_status']} | Hygiene score: {result['score']}/100", 12, True)
    y -= 12
    for finding in result["findings"]:
        line(f"{finding['status'].upper()} - {finding['check']}", 12, True)
        line(finding["recommendation"])
        y -= 7
    line(result["limitations"], 10)
    canvas.save()
    return output.getvalue()
