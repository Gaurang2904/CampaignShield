"""
Phase 9 — Report Generation
Produces JSON and PDF incident reports per campaign.
Optional: GPT-4o natural-language narrative (requires OPENAI_API_KEY).
"""

import os
import json
import io
from datetime import datetime
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, Image
)
from dotenv import load_dotenv

load_dotenv()

REPORTS_DIR = Path("data/reports")
REPORTS_DIR.mkdir(parents=True, exist_ok=True)

OPENAI_ENABLED = bool(os.getenv("OPENAI_API_KEY", ""))


def _confidence_bar_chart(campaign_records: list[dict]) -> bytes:
    """Returns PNG bytes of a confidence bar chart for all campaigns."""
    labels = [f"C{r['cluster_id']}" for r in campaign_records]
    scores = [r.get("confidence", 0) for r in campaign_records]
    colors_bars = ["#00D4AA" if s >= 0.6 else "#F59E0B" if s >= 0.4 else "#EF4444"
                   for s in scores]

    fig, ax = plt.subplots(figsize=(8, max(3, len(labels) * 0.4)))
    bars = ax.barh(labels, scores, color=colors_bars)
    ax.set_xlim(0, 1)
    ax.set_xlabel("Confidence Score C(k)", fontsize=10)
    ax.set_title("Campaign Attribution Confidence", fontsize=12, fontweight="bold")
    ax.axvline(0.6, color="#6B7280", linestyle="--", linewidth=0.8, alpha=0.7)
    ax.text(0.61, -0.5, "High confidence threshold", fontsize=7, color="#6B7280")
    for bar, score in zip(bars, scores):
        ax.text(score + 0.01, bar.get_y() + bar.get_height() / 2,
                f"{score:.2f}", va="center", fontsize=8)
    plt.tight_layout()
    buf = io.BytesIO()
    plt.savefig(buf, format="png", dpi=150)
    plt.close(fig)
    return buf.getvalue()


def _openai_narrative(campaign_rec: dict) -> str:
    try:
        from openai import OpenAI
        client = OpenAI()
        summary = {k: v for k, v in campaign_rec.items()
                   if k not in ("ip_asns", "ip_scores", "drift_events")}
        prompt = (
            "You are a senior threat intelligence analyst. Write a concise 2-paragraph "
            "incident summary for the following attack campaign attribution results. "
            "Focus on the evidence for coordination, confidence level interpretation, "
            "and recommended defensive actions.\n\n"
            f"Campaign data:\n{json.dumps(summary, indent=2, default=str)}"
        )
        resp = client.chat.completions.create(
            model="gpt-4o",
            messages=[{"role": "user", "content": prompt}],
            max_tokens=400,
        )
        return resp.choices[0].message.content
    except Exception as e:
        return f"(Narrative generation unavailable: {e})"


def generate_json(job_id: str, campaign_records: list[dict]) -> str:
    """Write JSON report; return file path."""
    output = {
        "job_id":    job_id,
        "generated": datetime.utcnow().isoformat() + "Z",
        "campaigns": campaign_records,
    }
    path = REPORTS_DIR / f"{job_id}_report.json"
    path.write_text(json.dumps(output, indent=2, default=str), encoding="utf-8")
    return str(path)


def generate_pdf(job_id: str, campaign_records: list[dict]) -> str:
    """Write PDF incident report; return file path."""
    path = str(REPORTS_DIR / f"{job_id}_report.pdf")
    doc  = SimpleDocTemplate(path, pagesize=A4,
                             leftMargin=2*cm, rightMargin=2*cm,
                             topMargin=2*cm, bottomMargin=2*cm)
    styles = getSampleStyleSheet()
    story  = []

    CYAN = colors.HexColor("#00D4AA")
    DARK = colors.HexColor("#0A0F1E")

    title_style = ParagraphStyle("Title", parent=styles["Heading1"],
                                 textColor=DARK, fontSize=18, spaceAfter=6)
    sub_style   = ParagraphStyle("Sub", parent=styles["Normal"],
                                 textColor=colors.HexColor("#6B7280"), fontSize=9)
    head2_style = ParagraphStyle("H2", parent=styles["Heading2"],
                                 textColor=DARK, fontSize=12, spaceBefore=12, spaceAfter=4)

    story.append(Paragraph("CampaignShield Incident Report", title_style))
    story.append(Paragraph(
        f"Job ID: {job_id} &nbsp;|&nbsp; Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}",
        sub_style
    ))
    story.append(Spacer(1, 0.4*cm))

    # Summary table
    story.append(Paragraph("Executive Summary", head2_style))
    table_data = [["Campaign", "IPs", "B(k)", "I(k)", "T(k)", "M(k)", "C(k)", "Drift"]]
    for rec in campaign_records:
        drift = "YES" if rec.get("drift_flagged") else "no"
        table_data.append([
            f"C{rec['cluster_id']}",
            str(rec.get("ip_count", "?")),
            f"{rec.get('cohesion', 0):.2f}",
            f"{rec.get('infra_overlap', 0):.2f}",
            f"{rec.get('timing_corr', 0):.2f}",
            f"{rec.get('threat_match', 0):.2f}",
            f"{rec.get('confidence', 0):.2f}",
            drift,
        ])

    tbl = Table(table_data, repeatRows=1)
    tbl.setStyle(TableStyle([
        ("BACKGROUND",  (0, 0), (-1, 0),  CYAN),
        ("TEXTCOLOR",   (0, 0), (-1, 0),  colors.white),
        ("FONTSIZE",    (0, 0), (-1, 0),  9),
        ("FONTNAME",    (0, 0), (-1, 0),  "Helvetica-Bold"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F4F6F9")]),
        ("FONTSIZE",    (0, 1), (-1, -1), 8),
        ("GRID",        (0, 0), (-1, -1), 0.3, colors.HexColor("#E5E7EB")),
        ("ALIGN",       (1, 0), (-1, -1), "CENTER"),
    ]))
    story.append(tbl)
    story.append(Spacer(1, 0.4*cm))

    # Confidence chart
    story.append(Paragraph("Confidence Score Overview", head2_style))
    chart_png = _confidence_bar_chart(campaign_records)
    img = Image(io.BytesIO(chart_png), width=14*cm, height=max(4*cm, len(campaign_records)*0.7*cm))
    story.append(img)
    story.append(Spacer(1, 0.4*cm))

    # Per-campaign details
    story.append(Paragraph("Campaign Details", head2_style))
    for rec in campaign_records:
        cid = rec["cluster_id"]
        story.append(Paragraph(
            f"<b>Campaign C{cid}</b> — Confidence: {rec.get('confidence',0):.2f} | "
            f"IPs: {rec.get('ip_count','?')} | "
            f"Drift: {'YES' if rec.get('drift_flagged') else 'no'}",
            styles["Normal"]
        ))

        if OPENAI_ENABLED:
            narrative = _openai_narrative(rec)
            story.append(Paragraph(narrative, styles["Normal"]))

        ips = rec.get("ips", [])[:20]
        if ips:
            ip_text = ", ".join(ips) + ("..." if len(rec.get("ips", [])) > 20 else "")
            story.append(Paragraph(f"<i>IPs: {ip_text}</i>", sub_style))

        story.append(Spacer(1, 0.3*cm))

    doc.build(story)
    return path


def run(job_id: str, campaign_records: list[dict]) -> dict[str, str]:
    from database.db import get_session, Report

    print(f"[report] Generating reports for job_id={job_id} ...")
    json_path = generate_json(job_id, campaign_records)
    pdf_path  = generate_pdf(job_id, campaign_records)

    try:
        session = get_session()
        for fmt, path in [("json", json_path), ("pdf", pdf_path)]:
            session.add(Report(
                campaign_id = campaign_records[0].get("db_id", 0) if campaign_records else 0,
                format      = fmt,
                path        = path,
                created_at  = datetime.utcnow(),
            ))
        session.commit()
        session.close()
    except Exception as e:
        print(f"[report] DB unavailable (demo mode ok): {e.__class__.__name__}")

    print(f"[report] JSON: {json_path}")
    print(f"[report] PDF:  {pdf_path}")
    return {"json": json_path, "pdf": pdf_path}
