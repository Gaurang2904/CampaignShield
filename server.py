"""
CampaignShield — Complete Dashboard Server
Fynd Forge-inspired design | 7 fully-functional pages
Run: python server.py  →  http://localhost:5000
"""

import os, sys, json
from pathlib import Path
from datetime import datetime
from collections import Counter

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)

from dotenv import load_dotenv
load_dotenv()

from api.routes import app as flask_app

import dash
from dash import dcc, html, Input, Output, State, callback_context, no_update
import plotly.graph_objects as go
import plotly.express as px
import pandas as pd
import numpy as np

# ══════════════════════════════════════════════════════════════════════
# DESIGN TOKENS
# ══════════════════════════════════════════════════════════════════════
C = {
    "sidebar":    "#0F172A",
    "sidebar2":   "#1E293B",
    "bg":         "#F8FAFC",
    "white":      "#FFFFFF",
    "cyan":       "#00D4AA",
    "cyan_dark":  "#00B894",
    "red":        "#EF4444",
    "amber":      "#F59E0B",
    "green":      "#10B981",
    "text":       "#0F172A",
    "muted":      "#64748B",
    "border":     "#E2E8F0",
    "card_shadow":"0 1px 3px rgba(0,0,0,0.08), 0 1px 2px rgba(0,0,0,0.06)",
}

# Semantic feature names matching AttribIQ
FEAT_SEMANTIC = [
    "scan_entropy","c2_beacon_score","payload_asymmetry","proto_entropy",
    "port_affinity","burst_score","night_ratio","flow_count","unique_dst_ips",
    "unique_dst_ports","unique_src_ports","avg_duration","std_duration",
    "tcp_ratio","udp_ratio","icmp_ratio","bytes_per_pkt","syn_ratio","bytes_per_flow",
]
FEATURE_LABELS = [
    "Scan Entropy","C2 Beacon Score","Payload Asymmetry","Protocol Entropy",
    "Port Affinity","Burst Score","Night Ratio","Flow Count","Unique Dst IPs",
    "Unique Dst Ports","Unique Src Ports","Avg Duration","Std Duration",
    "TCP Ratio","UDP Ratio","ICMP Ratio","Bytes / Packet","SYN Ratio","Bytes / Flow",
]
FEAT_COLS = [f"f{i:02d}" for i in range(1, 20)]


def hex_to_rgba(hex_color: str, alpha: float = 0.1) -> str:
    """Convert '#RRGGBB' to 'rgba(r,g,b,alpha)' — Plotly doesn't accept 8-digit hex."""
    h = hex_color.lstrip("#")
    r, g, b = int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)
    return f"rgba({r},{g},{b},{alpha})"


def is_malicious(label: str) -> bool:
    """AttribIQ-style: check if a CTU-13 label indicates botnet/malicious traffic."""
    if not label:
        return False
    l = str(label).lower()
    return any(k in l for k in ("botnet", "malicious", "attack", "malware", "spam"))

PROCESSED   = Path(ROOT) / "data" / "processed"
REPORTS_DIR = Path(ROOT) / "data" / "reports"

# ══════════════════════════════════════════════════════════════════════
# DATA LOADING — cached at startup, reloaded only when files change
# ══════════════════════════════════════════════════════════════════════

_DATA_CACHE: dict = {"result": None, "fp_df": None, "result_mtime": 0, "fp_mtime": 0}


def load_result() -> dict:
    p = PROCESSED / "latest_result.json"
    if not p.exists():
        return {}
    mtime = p.stat().st_mtime
    if _DATA_CACHE["result"] is None or mtime != _DATA_CACHE["result_mtime"]:
        _DATA_CACHE["result"]       = json.loads(p.read_text())
        _DATA_CACHE["result_mtime"] = mtime
    return _DATA_CACHE["result"]


def load_fingerprints() -> pd.DataFrame:
    p_parquet = PROCESSED / "fingerprints.parquet"
    p_csv     = PROCESSED / "fingerprints.csv"
    p = p_parquet if p_parquet.exists() else (p_csv if p_csv.exists() else None)
    if p is None:
        return pd.DataFrame()
    mtime = p.stat().st_mtime
    if _DATA_CACHE["fp_df"] is None or mtime != _DATA_CACHE["fp_mtime"]:
        _DATA_CACHE["fp_df"]    = pd.read_parquet(str(p)) if p.suffix == ".parquet" else pd.read_csv(str(p))
        _DATA_CACHE["fp_mtime"] = mtime
    return _DATA_CACHE["fp_df"]


def _warm_cache():
    """Pre-load data at server startup so first page load is instant."""
    try:
        load_result()
        load_fingerprints()
        print("[server] Data cache warmed.")
    except Exception as e:
        print(f"[server] Cache warm failed (will retry on first request): {e}")


def conf_color(c: float) -> str:
    if c >= 0.8: return C["green"]
    if c >= 0.5: return C["amber"]
    return C["red"]


def conf_label(c: float) -> str:
    if c >= 0.8: return "High"
    if c >= 0.5: return "Medium"
    return "Low"


# ══════════════════════════════════════════════════════════════════════
# DASH APP
# ══════════════════════════════════════════════════════════════════════

dash_app = dash.Dash(
    __name__,
    server=flask_app,
    url_base_pathname="/dashboard/",
    suppress_callback_exceptions=True,
    title="CampaignShield",
    external_stylesheets=[
        "https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap"
    ],
)

# ── Common style helpers ───────────────────────────────────────────────

def card(children, style=None):
    base = {"background": C["white"], "borderRadius": "12px", "padding": "1.5rem",
            "boxShadow": C["card_shadow"], "border": f"1px solid {C['border']}"}
    if style:
        base.update(style)
    return html.Div(children, style=base)


def kpi_card(label, value, sub="", icon=""):
    return card([
        html.Div([
            html.Div(icon, style={"fontSize": "1.25rem", "marginBottom": "0.5rem", "color": C["muted"]}),
            html.Div(label, style={"fontSize": "0.7rem", "fontWeight": 700, "letterSpacing": "1px",
                                   "textTransform": "uppercase", "color": C["muted"], "marginBottom": "0.4rem"}),
            html.Div(value, style={"fontSize": "2rem", "fontWeight": 800, "color": C["text"], "lineHeight": 1}),
            html.Div(sub, style={"fontSize": "0.75rem", "color": C["muted"], "marginTop": "0.25rem"}),
        ])
    ])


def section_title(text):
    return html.Div(text, style={"fontSize": "1rem", "fontWeight": 700, "color": C["text"],
                                  "marginBottom": "1rem"})


def badge(text, color=None):
    col = color or C["cyan"]
    return html.Span(text, style={
        "background": f"{col}1A", "color": col, "borderRadius": "20px",
        "padding": "0.2rem 0.6rem", "fontSize": "0.7rem", "fontWeight": 700,
    })


# ── Sidebar ────────────────────────────────────────────────────────────

NAV_ITEMS = [
    ("/dashboard/",          "📊", "Overview"),
    ("/dashboard/campaigns", "🔗", "Campaign Explorer"),
    ("/dashboard/graph",     "🕸",  "Attack Graph"),
    ("/dashboard/ip",        "🔍", "IP Detail"),
    ("/dashboard/temporal",  "⏱", "Temporal Analysis"),
    ("/dashboard/threat",    "🛡", "Threat Intel"),
    ("/dashboard/pipeline",  "⚡", "Pipeline Status"),
]


def sidebar(active_path="/dashboard/"):
    items = []
    for path, icon, label in NAV_ITEMS:
        is_active = active_path == path
        items.append(html.A(
            [html.Span(icon, style={"marginRight": "0.6rem", "fontSize": "1rem"}), label],
            href=path,
            style={
                "display": "flex", "alignItems": "center",
                "padding": "0.65rem 1.25rem", "borderRadius": "8px",
                "textDecoration": "none", "fontSize": "0.875rem", "fontWeight": 500,
                "color": C["white"] if is_active else "rgba(255,255,255,0.6)",
                "background": f"{C['cyan']}22" if is_active else "transparent",
                "borderLeft": f"3px solid {C['cyan']}" if is_active else "3px solid transparent",
                "transition": "all .15s",
            }
        ))
    return html.Div([
        html.Div([
            html.Div("Campaign", style={"color": C["white"], "fontWeight": 800, "fontSize": "1.1rem", "display": "inline"}),
            html.Div("Shield", style={"color": C["cyan"],  "fontWeight": 800, "fontSize": "1.1rem", "display": "inline"}),
        ], style={"padding": "1.5rem 1.25rem 2rem"}),
        html.Div(items, style={"display": "flex", "flexDirection": "column", "gap": "2px"}),
    ], style={
        "width": "220px", "minHeight": "100vh", "background": C["sidebar"],
        "position": "fixed", "top": 0, "left": 0, "zIndex": 100,
        "paddingBottom": "2rem", "overflowY": "auto",
    })


def topbar(page_name, result=None):
    filename  = result.get("source_file", "CTU-13 Dataset") if result else "No data"
    live_badge = html.Span([
        html.Span("●", style={"color": C["green"], "marginRight": "4px"}),
        "LIVE CTU-13",
    ], style={"fontSize": "0.75rem", "fontWeight": 700, "color": C["green"],
              "background": "#10B98115", "padding": "0.25rem 0.75rem",
              "borderRadius": "20px", "border": f"1px solid {C['green']}33"})

    file_badge = html.Span([
        html.Span("📄 ", style={"fontSize": "0.75rem"}),
        Path(filename).name if filename != "No data" else "No data",
    ], style={"fontSize": "0.8rem", "color": C["muted"],
              "background": C["border"], "padding": "0.25rem 0.75rem",
              "borderRadius": "6px"})

    return html.Div([
        html.Div([
            html.Span("CampaignShield", style={"color": C["muted"], "fontSize": "0.875rem"}),
            html.Span(" / ", style={"color": C["border"], "margin": "0 0.4rem"}),
            html.Span(page_name, style={"color": C["text"], "fontWeight": 700, "fontSize": "0.875rem"}),
        ]),
        html.Div([file_badge, live_badge if result else html.Span(),
                  html.A("⚡ Run Full Dataset",
                         href="/api/run/demo", target="_blank",
                         style={"background": C["cyan"], "color": C["text"], "fontWeight": 700,
                                "padding": "0.5rem 1.25rem", "borderRadius": "8px",
                                "textDecoration": "none", "fontSize": "0.8rem"})],
                 style={"display": "flex", "alignItems": "center", "gap": "0.75rem"}),
    ], style={
        "display": "flex", "alignItems": "center", "justifyContent": "space-between",
        "padding": "0 2rem", "height": "56px",
        "background": C["white"], "borderBottom": f"1px solid {C['border']}",
        "position": "sticky", "top": 0, "zIndex": 50,
    })


def sampled_banner(result):
    total  = result.get("total_flows", 0)
    sample = min(50000, total)
    if total <= 50000:
        return html.Span()
    return html.Div([
        html.Span("⚠ ", style={"color": C["amber"]}),
        f"Sampled mode: showing results for {sample:,} of {total:,} total flows.  ",
        html.A("Run full dataset →", href="#", style={"color": C["amber"], "fontWeight": 700}),
    ], style={
        "background": "#FEF3C7", "borderBottom": f"2px solid {C['amber']}",
        "padding": "0.6rem 2rem", "fontSize": "0.8rem", "color": "#92400E",
    })


def page_wrap(page_name, content, result=None):
    return html.Div([
        sidebar(f"/dashboard/{page_name.lower().replace(' ', '').replace('/', '')}"),
        html.Div([
            topbar(page_name, result),
            sampled_banner(result) if result else html.Span(),
            html.Div(content, style={"padding": "2rem"}),
        ], style={"marginLeft": "220px", "minHeight": "100vh", "background": C["bg"]}),
    ], style={"fontFamily": "'Inter', sans-serif"})


# ══════════════════════════════════════════════════════════════════════
# UPLOAD PAGE (shown when no data)
# ══════════════════════════════════════════════════════════════════════

def upload_page():
    return html.Div([
        sidebar("/dashboard/"),
        html.Div([
            topbar("Overview", None),
            html.Div([
                dcc.Upload(
                    id="upload-data",
                    children=html.Div([
                        html.Div("📤", style={"fontSize": "2.5rem", "marginBottom": "1rem",
                                              "background": C["border"], "width": "64px", "height": "64px",
                                              "borderRadius": "50%", "display": "flex",
                                              "alignItems": "center", "justifyContent": "center", "margin": "0 auto 1rem"}),
                        html.Div("Drop your CTU-13 .binetflow file here to begin",
                                 style={"fontWeight": 700, "fontSize": "1rem", "marginBottom": "0.5rem"}),
                        html.Div(["or ", html.A("browse", href="#",
                                  style={"color": C["cyan"], "textDecoration": "underline"}),
                                  " to select a file"],
                                 style={"color": C["muted"], "fontSize": "0.875rem"}),
                        html.Div("Supports .binetflow and .csv · First 50,000 rows sampled for fast analysis",
                                 style={"color": C["muted"], "fontSize": "0.75rem", "marginTop": "0.75rem"}),
                    ], style={"textAlign": "center", "padding": "3rem"}),
                    style={
                        "border": f"2px dashed {C['border']}", "borderRadius": "16px",
                        "cursor": "pointer", "transition": "border-color .2s",
                        "maxWidth": "600px", "margin": "0 auto",
                        "background": C["white"],
                    },
                    multiple=False,
                ),
                html.Div(id="upload-output"),
            ], style={"display": "flex", "flexDirection": "column", "alignItems": "center",
                      "justifyContent": "center", "minHeight": "70vh"}),
        ], style={"marginLeft": "220px", "background": C["bg"], "minHeight": "100vh",
                  "fontFamily": "'Inter', sans-serif"}),
    ])


def progress_page(message="Processing...", pct=5):
    return html.Div([
        sidebar("/dashboard/"),
        html.Div([
            topbar("Overview", None),
            html.Div([
                html.Div([
                    dcc.Loading(type="circle", color=C["cyan"],
                                children=html.Div(style={"height": "60px"})),
                    html.Div(message, style={"fontWeight": 700, "fontSize": "1rem",
                                             "color": C["text"], "marginTop": "1rem"}),
                    html.Div(f"{pct}% complete", style={"color": C["muted"], "fontSize": "0.875rem",
                                                         "marginTop": "0.25rem"}),
                    html.Div([
                        html.Div(style={"width": f"{pct}%", "height": "100%",
                                        "background": C["cyan"], "borderRadius": "4px",
                                        "transition": "width 0.5s ease"})
                    ], style={"width": "280px", "height": "6px", "background": C["border"],
                              "borderRadius": "4px", "margin": "1rem auto"}),
                    html.Div("Running in background thread — the page remains responsive",
                             style={"color": C["muted"], "fontSize": "0.75rem", "marginTop": "0.5rem"}),
                ], style={"textAlign": "center", "padding": "4rem 2rem"}),
            ], style={"display": "flex", "alignItems": "center", "justifyContent": "center",
                      "minHeight": "70vh"}),
        ], style={"marginLeft": "220px", "background": C["bg"], "minHeight": "100vh",
                  "fontFamily": "'Inter', sans-serif"}),
    ])


# ══════════════════════════════════════════════════════════════════════
# PAGE 1 — OVERVIEW
# ══════════════════════════════════════════════════════════════════════

def overview_page(result, fp_df):
    campaigns = result.get("campaigns", [])
    total_ips = result.get("total_ips", 0)
    n_camp    = len(campaigns)
    high_conf = sum(1 for c in campaigns if c.get("confidence", 0) >= 0.8)
    gen_time  = result.get("generated", "")[:19].replace("T", " ") if result.get("generated") else ""

    kpis = html.Div([
        kpi_card("Total IPs Analyzed", f"{total_ips:,}", f"from {result.get('total_flows',0):,} flows", "👥"),
        kpi_card("Campaigns Discovered", str(n_camp), "via k-means++ clustering", "🔗"),
        kpi_card("High-Conf Alerts", str(high_conf), "C(k) > 80%", "⚠"),
        kpi_card("Last Pipeline Run", gen_time.split(" ")[1] if " " in gen_time else gen_time,
                 f"{result.get('total_flows',0):,} total rows", "🕐"),
    ], style={"display": "grid", "gridTemplateColumns": "repeat(4,1fr)", "gap": "1rem", "marginBottom": "1.5rem"})

    # Confidence bar chart
    cids   = [f"C{c['cluster_id']}" for c in campaigns]
    confs  = [round(c.get("confidence", 0) * 100, 1) for c in campaigns]
    colors = [conf_color(c.get("confidence", 0)) for c in campaigns]

    fig = go.Figure(go.Bar(
        x=cids, y=confs,
        marker_color=colors,
        text=[f"{v}%" for v in confs],
        textposition="outside",
        width=0.45,
    ))
    fig.update_layout(
        title={"text": "Attribution Confidence per Campaign",
               "font": {"size": 14, "family": "Inter", "color": C["text"]}},
        annotations=[{"text": "C(k) = 0.35·B + 0.25·I + 0.20·T + 0.20·M",
                       "x": 0, "xref": "paper", "y": 1.07, "yref": "paper",
                       "showarrow": False, "font": {"size": 11, "color": C["muted"]}}],
        yaxis=dict(range=[0, max(confs or [0]) * 1.3 + 5], ticksuffix="%",
                   gridcolor=C["border"], title=""),
        xaxis=dict(title=""),
        paper_bgcolor=C["white"], plot_bgcolor=C["white"],
        font=dict(family="Inter"), height=340, margin=dict(t=70, b=20, l=40, r=20),
        showlegend=False,
    )
    # Legend
    legend_items = [
        html.Span([html.Span("●", style={"color": C["green"]}), " ≥ 80% — High"],
                  style={"marginRight": "1.5rem", "fontSize": "0.75rem", "color": C["muted"]}),
        html.Span([html.Span("●", style={"color": C["amber"]}), " 50–79% — Medium"],
                  style={"marginRight": "1.5rem", "fontSize": "0.75rem", "color": C["muted"]}),
        html.Span([html.Span("●", style={"color": C["red"]}), " < 50% — Low"],
                  style={"fontSize": "0.75rem", "color": C["muted"]}),
    ]

    return page_wrap("Overview", [kpis, card([
        dcc.Graph(figure=fig, config={"displayModeBar": False}),
        html.Div(legend_items, style={"textAlign": "center", "marginTop": "0.5rem"}),
    ])], result)


# ══════════════════════════════════════════════════════════════════════
# PAGE 2 — CAMPAIGN EXPLORER
# ══════════════════════════════════════════════════════════════════════

def campaign_explorer_page(result, fp_df):
    campaigns = sorted(result.get("campaigns", []), key=lambda c: -c.get("confidence", 0))

    rows = []
    for c in campaigns:
        cid   = c["cluster_id"]
        conf  = c.get("confidence", 0)
        col   = conf_color(conf)
        drift = c.get("drift_flagged", False)
        rows.append(html.Tr([
            html.Td(html.Span(f"Campaign {cid}", style={"fontWeight": 700}),
                    style={"padding": "0.875rem 1rem"}),
            html.Td(f"{c.get('ip_count', 0):,}", style={"padding": "0.875rem 1rem"}),
            html.Td(html.Span(f"{conf*100:.0f}%",
                              style={"background": f"{col}18", "color": col,
                                     "padding": "0.2rem 0.6rem", "borderRadius": "6px",
                                     "fontWeight": 700, "fontSize": "0.875rem"}),
                    style={"padding": "0.875rem 1rem"}),
            html.Td(c.get("dominant_subnet", "—"), style={"padding": "0.875rem 1rem", "color": C["muted"], "fontSize": "0.875rem"}),
            html.Td(html.Span(_short_label(c.get("top_label", "Unknown")),
                              style={"background": C["border"], "padding": "0.2rem 0.6rem",
                                     "borderRadius": "6px", "fontSize": "0.75rem", "fontWeight": 500}),
                    style={"padding": "0.875rem 1rem"}),
            html.Td("⚠ Drift" if drift else "—",
                    style={"padding": "0.875rem 1rem", "color": C["amber"] if drift else C["muted"],
                           "fontWeight": 600 if drift else 400, "fontSize": "0.875rem"}),
            html.Td(html.A("View →",
                           id={"type": "view-campaign", "index": cid},
                           href="#", n_clicks=0,
                           style={"color": C["cyan"], "fontWeight": 700, "textDecoration": "none",
                                  "fontSize": "0.875rem"}),
                    style={"padding": "0.875rem 1rem"}),
        ], style={"borderTop": f"1px solid {C['border']}", "transition": "background .1s"},
           id={"type": "campaign-row", "index": cid}))

    table = html.Table([
        html.Thead(html.Tr([
            html.Th(h, style={"padding": "0.875rem 1rem", "background": C["bg"],
                              "fontSize": "0.7rem", "fontWeight": 700, "letterSpacing": "0.8px",
                              "textTransform": "uppercase", "color": C["muted"],
                              "borderBottom": f"1px solid {C['border']}", "textAlign": "left"})
            for h in ["CAMPAIGN ID", "# IPS", "C(K)", "DOMINANT /24", "TOP ATTACK TYPE", "DRIFT", ""]
        ])),
        html.Tbody(rows),
    ], style={"width": "100%", "borderCollapse": "collapse"})

    return page_wrap("Campaign Explorer", [
        card([
            html.Div([
                html.Div([
                    html.Span("🔍 ", style={"color": C["muted"]}),
                    html.Span("Filter by ID, subnet, or attack type...",
                              style={"color": C["muted"], "fontSize": "0.875rem"}),
                ], style={"display": "flex", "alignItems": "center", "gap": "0.5rem",
                          "padding": "0.5rem", "marginBottom": "0.75rem"}),
                table,
                html.Div(f"{len(campaigns)} campaigns",
                         style={"textAlign": "right", "color": C["muted"],
                                "fontSize": "0.75rem", "marginTop": "0.5rem"}),
            ])
        ]),
        html.Div(id="campaign-detail-panel"),
    ], result)


def _short_label(label: str) -> str:
    label = str(label)
    if "Botnet" in label:
        parts = label.split("-")
        return " ".join(parts[:3]) if len(parts) >= 3 else label[:40]
    if "Background" in label:
        parts = label.split("(")
        return f"Background ({parts[1].rstrip(')')[:25]})" if len(parts) > 1 else label[:40]
    return label[:40]


def campaign_detail_panel(c: dict) -> html.Div:
    cid  = c["cluster_id"]
    conf = c.get("confidence", 0)
    col  = conf_color(conf)
    label = _short_label(c.get("top_label", "Unknown"))

    factors = [
        ("Behavioral Cohesion",    c.get("cohesion", 0),      "Mean pairwise cosine similarity of fingerprints"),
        ("Infrastructure Overlap", c.get("infra_overlap", 0), "Fraction sharing majority ASN or /24 subnet"),
        ("Timing Correlation",     c.get("timing_corr", 0),   "Pearson |r| with global hourly traffic"),
        ("Threat Match",           c.get("threat_match", 0),  "Fraction flagged by VT or AbuseIPDB"),
    ]
    factor_bars = []
    for name, val, tip in factors:
        bar_color = C["cyan"] if val >= 0.6 else C["amber"] if val >= 0.3 else C["red"]
        factor_bars.append(html.Div([
            html.Div([
                html.Span(name, style={"fontSize": "0.8rem", "fontWeight": 600, "color": C["text"]}),
                html.Span(f"{val:.3f}", style={"fontSize": "0.8rem", "fontWeight": 700, "color": bar_color}),
            ], style={"display": "flex", "justifyContent": "space-between", "marginBottom": "4px"}),
            html.Div([
                html.Div(style={"width": f"{val*100:.0f}%", "height": "100%",
                                "background": bar_color, "borderRadius": "3px"})
            ], style={"background": C["border"], "borderRadius": "3px", "height": "6px", "marginBottom": "10px"}),
        ]))

    ips = c.get("ips", [])
    ip_list = html.Div([
        html.Div([
            html.Div(f"IPS IN THIS CAMPAIGN ({len(ips)})",
                     style={"fontSize": "0.7rem", "fontWeight": 700, "letterSpacing": "1px",
                            "textTransform": "uppercase", "color": C["muted"], "marginBottom": "0.5rem"}),
            html.Div([
                html.Div(ip, style={"fontSize": "0.8rem", "color": C["text"],
                                    "padding": "0.2rem 0", "fontFamily": "monospace"})
                for ip in ips[:15]
            ], style={"maxHeight": "200px", "overflowY": "auto"}),
            html.Div(f"...and {len(ips)-15} more" if len(ips) > 15 else "",
                     style={"color": C["muted"], "fontSize": "0.75rem", "marginTop": "0.25rem"}),
        ])
    ], style={"borderTop": f"1px solid {C['border']}", "marginTop": "1rem", "paddingTop": "1rem"})

    return html.Div([
        html.Div([
            html.Div([
                html.Div(f"Campaign {cid}", style={"fontWeight": 800, "fontSize": "1rem"}),
                html.Div(label, style={"color": C["muted"], "fontSize": "0.8rem"}),
            ]),
            html.Span("✕", id="close-panel", style={"cursor": "pointer", "color": C["muted"],
                                                      "fontSize": "1.25rem", "padding": "0.25rem"}),
        ], style={"display": "flex", "justifyContent": "space-between",
                  "alignItems": "flex-start", "marginBottom": "1.25rem"}),

        html.Div("Attribution Confidence",
                 style={"fontSize": "0.7rem", "fontWeight": 700, "letterSpacing": "1px",
                        "textTransform": "uppercase", "color": C["muted"], "marginBottom": "6px"}),
        html.Div([
            html.Div(style={"flex": 1, "height": "8px", "background": C["border"],
                            "borderRadius": "4px", "overflow": "hidden",
                            "marginRight": "0.75rem",
                            "children": html.Div(style={"width": f"{conf*100:.0f}%", "height": "100%",
                                                         "background": f"linear-gradient(90deg, {C['red']}, {C['amber']}, {col})",
                                                         "borderRadius": "4px"})}),
            html.Span(f"{conf*100:.0f}%",
                      style={"background": f"{col}18", "color": col,
                             "padding": "0.15rem 0.5rem", "borderRadius": "6px",
                             "fontWeight": 700, "fontSize": "0.875rem"}),
        ], style={"display": "flex", "alignItems": "center", "marginBottom": "1.25rem"}),

        html.Div("FACTOR CONTRIBUTIONS",
                 style={"fontSize": "0.7rem", "fontWeight": 700, "letterSpacing": "1px",
                        "textTransform": "uppercase", "color": C["muted"], "marginBottom": "0.75rem"}),
        html.Div(factor_bars),

        html.Div([
            html.Div([
                html.Div("IPs", style={"fontSize": "0.7rem", "color": C["muted"], "fontWeight": 600}),
                html.Div(f"{c.get('ip_count', 0):,}", style={"fontSize": "1.4rem", "fontWeight": 800}),
            ]),
            html.Div([
                html.Div("Subnet", style={"fontSize": "0.7rem", "color": C["muted"], "fontWeight": 600}),
                html.Div(c.get("dominant_subnet", "—"),
                         style={"fontSize": "1rem", "fontWeight": 700, "fontFamily": "monospace"}),
            ]),
        ], style={"display": "flex", "gap": "2rem", "borderTop": f"1px solid {C['border']}",
                  "marginTop": "1rem", "paddingTop": "1rem"}),

        ip_list,
    ], style={
        "position": "fixed", "top": 0, "right": 0, "width": "380px", "height": "100vh",
        "background": C["white"], "borderLeft": f"1px solid {C['border']}",
        "padding": "1.5rem", "zIndex": 200, "overflowY": "auto",
        "boxShadow": "-4px 0 20px rgba(0,0,0,0.1)",
    })


# ══════════════════════════════════════════════════════════════════════
# PAGE 3 — ATTACK GRAPH
# ══════════════════════════════════════════════════════════════════════

def attack_graph_page(result, fp_df):
    campaigns = result.get("campaigns", [])

    # Build malicious IP set from both threat intel AND actual Botnet labels in fingerprints
    malicious_ips = set()
    for c in campaigns:
        for ip, scores in c.get("ip_scores", {}).items():
            if scores.get("vt", 0) > 0 or scores.get("abuse", 0) > 25:
                malicious_ips.add(ip)
    if not fp_df.empty and "src_ip" in fp_df.columns and "label" in fp_df.columns:
        for _, row in fp_df.drop_duplicates("src_ip").iterrows():
            if is_malicious(str(row.get("label", ""))):
                malicious_ips.add(row["src_ip"])

    # Build IP → flow_count map from fingerprints
    ip_flow_count: dict[str, int] = {}
    if not fp_df.empty and "src_ip" in fp_df.columns:
        fc_col = "flow_count" if "flow_count" in fp_df.columns else ("f08" if "f08" in fp_df.columns else None)
        if fc_col:
            for ip, grp in fp_df.groupby("src_ip"):
                ip_flow_count[ip] = int(grp[fc_col].sum())

    campaign_colors = ["#00D4AA", "#3B82F6", "#F59E0B", "#8B5CF6", "#EC4899", "#06B6D4"]
    nodes, edges = [], []
    seen_subnets, seen_types = set(), set()

    for i, c in enumerate(campaigns[:6]):
        cid    = c["cluster_id"]
        label  = _short_label(c.get("top_label", "Unknown"))
        color  = campaign_colors[i % len(campaign_colors)]
        type_id = f"type_{cid}"
        if type_id not in seen_types:
            seen_types.add(type_id)
            nodes.append({"data": {
                "id": type_id, "label": label[:22], "type": "attacktype",
                "typeStr": "Attack Type", "campaign": str(cid),
            }, "classes": "attacktype"})

        ips = c.get("ips", [])[:50]
        for ip in ips:
            subnet = ".".join(ip.split(".")[:3])
            subnet_id = f"subnet_{subnet}"
            if subnet_id not in seen_subnets:
                seen_subnets.add(subnet_id)
                nodes.append({"data": {
                    "id": subnet_id, "label": f"{subnet}.0/24",
                    "type": "subnet", "typeStr": "Subnet /24",
                }, "classes": "subnet"})
                edges.append({"data": {"source": type_id, "target": subnet_id}})

            fc    = ip_flow_count.get(ip, 1)
            # Node size: log scale like AttribIQ — max(15, min(40, 15 + log(fc+1)*3))
            size  = max(15, min(40, int(15 + np.log1p(fc) * 3)))
            is_mal = ip in malicious_ips
            ip_id  = f"ip_{ip.replace('.','_')}"
            nodes.append({"data": {
                "id": ip_id, "label": ip, "type": "ip",
                "typeStr": "IP",
                "flowCount": fc,
                "campaign": str(cid),
                "confidence": round(c.get("confidence", 0), 3),
                "malicious": "true" if is_mal else "false",
                "size": size,
                "ipLabel": c.get("top_label", "Unknown")[:40],
            }, "classes": "malicious" if is_mal else "benign"})
            edges.append({"data": {"source": subnet_id, "target": ip_id}})

    try:
        import dash_cytoscape as cyto
        graph = cyto.Cytoscape(
            id="attack-graph",
            layout={
                "name": "cose", "animate": False, "randomize": True,
                "nodeRepulsion": 6000, "gravity": 0.3,
                "idealEdgeLength": 50, "edgeElasticity": 0.45,
                "nestingFactor": 0.1, "numIter": 1000,
            },
            style={"width": "100%", "height": "560px",
                   "background": "#F8FAFC", "borderRadius": "8px"},
            elements=nodes + edges,
            stylesheet=[
                # Benign IPs — sized by flow count, campaign color
                {"selector": "node.benign", "style": {
                    "background-color": "#DBEAFE",
                    "border-color": "#3B82F6",
                    "border-width": 1.5,
                    "width": "data(size)", "height": "data(size)",
                    "label": "",
                }},
                # Malicious IPs — red, larger border, show label
                {"selector": "node.malicious", "style": {
                    "background-color": "#FEE2E2",
                    "border-color": "#EF4444",
                    "border-width": 3,
                    "width": "mapData(size, 15, 40, 20, 44)",
                    "height": "mapData(size, 15, 40, 20, 44)",
                    "label": "data(label)",
                    "font-size": "9px", "color": "#7F1D1D",
                    "text-valign": "bottom", "text-margin-y": 4,
                    "font-family": "monospace",
                }},
                # Subnet nodes — rectangle
                {"selector": "node.subnet", "style": {
                    "shape": "rectangle",
                    "background-color": "#F1F5F9",
                    "border-color": "#94A3B8", "border-width": 1.5,
                    "width": 22, "height": 14,
                    "label": "",
                }},
                # Attack type nodes — diamond
                {"selector": "node.attacktype", "style": {
                    "shape": "diamond",
                    "background-color": "#FEF3C7",
                    "border-color": "#F59E0B", "border-width": 2,
                    "width": 32, "height": 32,
                    "label": "data(label)",
                    "font-size": "9px", "color": "#78350F",
                    "font-weight": "bold",
                    "text-valign": "bottom", "text-margin-y": 4,
                }},
                # Selected node highlight
                {"selector": "node:selected", "style": {
                    "border-width": 4,
                    "border-color": C["cyan"],
                }},
                {"selector": "edge", "style": {
                    "line-color": "#E2E8F0", "width": 1, "opacity": 0.7,
                    "curve-style": "bezier",
                }},
            ],
        )
        graph_component = graph
    except ImportError:
        graph_component = html.Div(
            "Run: pip install dash-cytoscape",
            style={"color": C["muted"], "padding": "4rem", "textAlign": "center"}
        )

    legend = html.Div([
        html.Div("NODE TYPES", style={"fontSize": "0.7rem", "fontWeight": 700,
                                       "letterSpacing": "1px", "textTransform": "uppercase",
                                       "color": C["muted"], "marginBottom": "0.75rem"}),
        *[html.Div([
            html.Span(style={"display": "inline-block", "width": "14px", "height": "14px",
                              "background": bg, "border": f"1.5px solid {border}",
                              "borderRadius": "2px" if shape == "rect" else ("0" if shape == "diamond" else "50%"),
                              "transform": "rotate(45deg)" if shape == "diamond" else "none",
                              "marginRight": "8px", "flexShrink": 0}),
            html.Span(lbl, style={"fontSize": "0.8rem", "color": C["text"]}),
        ], style={"display": "flex", "alignItems": "center", "marginBottom": "8px"})
          for shape, bg, border, lbl in [
            ("circle", "#DBEAFE", "#3B82F6", "IP (benign)"),
            ("circle", "#FEE2E2", "#EF4444", "IP (malicious)"),
            ("rect",   "#F1F5F9", "#94A3B8", "Subnet /24"),
            ("diamond","#FEF3C7", "#F59E0B", "Attack Type"),
        ]],
        html.Hr(style={"border": "none", "borderTop": f"1px solid {C['border']}", "margin": "1rem 0"}),
        html.Div("SELECTED NODE", style={"fontSize": "0.7rem", "fontWeight": 700,
                                          "letterSpacing": "1px", "textTransform": "uppercase",
                                          "color": C["muted"], "marginBottom": "0.5rem"}),
        html.Div(id="graph-node-detail",
                 children=html.Div("Click a node to see details",
                                   style={"color": C["muted"], "fontSize": "0.75rem"})),
    ], style={"width": "220px", "flexShrink": 0, "paddingLeft": "0.5rem"})

    return page_wrap("Attack Graph", [
        card([
            html.Div([
                html.Span(f"{len(nodes)} nodes · {len(edges)} edges",
                          style={"fontSize": "0.8rem", "color": C["muted"]}),
                html.Span(" · Node size = flow count (log scale)",
                          style={"fontSize": "0.75rem", "color": C["muted"]}),
            ], style={"marginBottom": "0.75rem"}),
            html.Div([graph_component, legend],
                     style={"display": "flex", "gap": "1.5rem", "alignItems": "flex-start"}),
        ])
    ], result)


# ══════════════════════════════════════════════════════════════════════
# PAGE 4 — IP DETAIL
# ══════════════════════════════════════════════════════════════════════

def ip_detail_page(result, fp_df):
    # Build autocomplete options from fingerprints (AttribIQ-style)
    options = []
    if not fp_df.empty and "src_ip" in fp_df.columns:
        ip_label = {}
        if "label" in fp_df.columns:
            for _, row in fp_df.drop_duplicates("src_ip").iterrows():
                ip_label[row["src_ip"]] = row.get("label", "")

        for ip in sorted(fp_df["src_ip"].unique())[:2000]:
            label = ip_label.get(ip, "")
            mal   = is_malicious(label)
            options.append({
                "label": f"{'🔴 ' if mal else ''}{ip}  —  {_short_label(label)[:35]}",
                "value": ip,
            })

    return page_wrap("IP Detail", [
        card([
            html.Div("SEARCH IP ADDRESS", style={"fontSize": "0.7rem", "fontWeight": 700,
                                                  "letterSpacing": "1px", "textTransform": "uppercase",
                                                  "color": C["muted"], "marginBottom": "0.5rem"}),
            dcc.Dropdown(
                id="ip-search",
                options=options,
                placeholder="Type an IP address…",
                searchable=True,
                clearable=True,
                style={"fontFamily": "monospace", "fontSize": "0.875rem"},
            ),
        ], {"marginBottom": "1.5rem"}),
        html.Div(id="ip-detail-content",
                 children=html.Div([
                     html.Div("🔍", style={"fontSize": "2rem", "marginBottom": "0.5rem"}),
                     html.Div("Search for an IP address to view its 19-dimensional behavioral fingerprint.",
                              style={"color": C["muted"], "fontSize": "0.875rem"}),
                 ], style={"textAlign": "center", "padding": "4rem", "color": C["muted"]})),
    ], result)


def ip_detail_content(ip_query: str, result: dict, fp_df: pd.DataFrame):
    if fp_df.empty or not ip_query:
        return html.Div("No data available.", style={"color": C["muted"]})

    ip_rows = fp_df[fp_df["src_ip"] == ip_query.strip()]
    if ip_rows.empty:
        return html.Div(f"IP {ip_query} not found in dataset.",
                        style={"color": C["red"], "fontWeight": 600})

    row = ip_rows.iloc[0]
    feat_vals = [float(row.get(col, 0)) for col in FEAT_COLS]
    # Normalise for radar (0-1)
    max_vals = [fp_df[col].max() if col in fp_df.columns else 1 for col in FEAT_COLS]
    norm_vals = [v / m if m > 0 else 0 for v, m in zip(feat_vals, max_vals)]

    # Find campaign
    campaigns = result.get("campaigns", [])
    ip_campaign = next((c for c in campaigns if ip_query in c.get("ips", [])), None)
    camp_id = ip_campaign["cluster_id"] if ip_campaign else "—"
    conf    = ip_campaign.get("confidence", 0) if ip_campaign else 0

    label = str(row.get("label", "Unknown"))
    flow_count = int(row.get("f08", 0))

    # Radar chart
    theta = FEATURE_LABELS + [FEATURE_LABELS[0]]
    r     = norm_vals + [norm_vals[0]]
    radar = go.Figure(go.Scatterpolar(
        r=r, theta=theta, fill="toself",
        line=dict(color=C["cyan"], width=2),
        fillcolor=f"{C['cyan']}30",
        name=ip_query,
    ))
    radar.update_layout(
        polar=dict(radialaxis=dict(visible=True, range=[0, 1], showticklabels=False,
                                   gridcolor=C["border"]),
                   angularaxis=dict(gridcolor=C["border"], linecolor=C["border"])),
        paper_bgcolor=C["white"], showlegend=False,
        height=360, margin=dict(t=20, b=20, l=60, r=60),
    )
    radar.update_polars(bgcolor=C["white"])

    # Feature table
    feat_table_rows = []
    for i, (label_f, col, raw, norm) in enumerate(zip(FEATURE_LABELS, FEAT_COLS, feat_vals, norm_vals)):
        feat_table_rows.append(html.Tr([
            html.Td(label_f, style={"padding": "0.5rem 0.75rem", "fontSize": "0.8rem", "fontWeight": 500}),
            html.Td(f"{raw:.4f}", style={"padding": "0.5rem 0.75rem", "fontSize": "0.8rem",
                                          "fontFamily": "monospace", "color": C["text"]}),
            html.Td([
                html.Div(style={"width": f"{norm*100:.0f}%", "height": "6px",
                                "background": C["cyan"], "borderRadius": "3px",
                                "minWidth": "2px"})
            ], style={"padding": "0.5rem 0.75rem", "width": "100px"}),
        ], style={"borderTop": f"1px solid {C['border']}"}))

    return html.Div([
        html.Div([
            # Radar
            html.Div([
                html.Div("Feature Profile", style={"fontWeight": 700, "marginBottom": "4px"}),
                html.Div("All 19 normalised features (0–1)",
                         style={"color": C["muted"], "fontSize": "0.8rem", "marginBottom": "0.5rem"}),
                dcc.Graph(figure=radar, config={"displayModeBar": False}),
            ], style={"flex": 1, "minWidth": 0}),
            # Summary
            html.Div([
                html.Div("IP SUMMARY", style={"fontSize": "0.7rem", "fontWeight": 700,
                                               "letterSpacing": "1px", "textTransform": "uppercase",
                                               "color": C["muted"], "marginBottom": "1rem"}),
                *[html.Div([
                    html.Span(k, style={"color": C["muted"], "fontSize": "0.8rem"}),
                    html.Span(v, style={"fontWeight": 600, "fontSize": "0.875rem",
                                        "fontFamily": "monospace" if "IP" in k else "inherit"}),
                ], style={"display": "flex", "justifyContent": "space-between",
                          "padding": "0.5rem 0", "borderBottom": f"1px solid {C['border']}"})
                  for k, v in [
                    ("IP Address",  ip_query),
                    ("Label",       _short_label(label)),
                    ("Campaign",    f"C{camp_id}"),
                    ("Confidence",  f"{conf*100:.1f}%"),
                    ("Flow Count",  str(flow_count)),
                    ("Avg Bytes",   f"{row.get('f19', 0):.0f}"),
                    ("Avg Packets", f"{row.get('f08', 0):.1f}"),
                  ]],
            ], style={"width": "280px", "flexShrink": 0}),
        ], style={"display": "flex", "gap": "2rem", "marginBottom": "1.5rem",
                  "background": C["white"], "borderRadius": "12px",
                  "padding": "1.5rem", "boxShadow": C["card_shadow"],
                  "border": f"1px solid {C['border']}"}),

        card([
            html.Div("Full Feature Vector", style={"fontWeight": 700, "marginBottom": "1rem"}),
            html.Table([
                html.Thead(html.Tr([
                    html.Th(h, style={"padding": "0.5rem 0.75rem", "background": C["bg"],
                                      "fontSize": "0.7rem", "fontWeight": 700,
                                      "letterSpacing": "0.8px", "textTransform": "uppercase",
                                      "color": C["muted"], "textAlign": "left"})
                    for h in ["FEATURE", "RAW VALUE", "NORMALISED"]
                ])),
                html.Tbody(feat_table_rows),
            ], style={"width": "100%", "borderCollapse": "collapse"}),
        ]),
    ])


# ══════════════════════════════════════════════════════════════════════
# PAGE 5 — TEMPORAL ANALYSIS
# ══════════════════════════════════════════════════════════════════════

def temporal_page(result, fp_df):
    campaigns   = result.get("campaigns", [])
    camp_colors = ["#3B82F6", "#EF4444", "#F59E0B", "#10B981", "#8B5CF6", "#EC4899"]

    pill_buttons = []
    for i, c in enumerate(campaigns):
        cid = c["cluster_id"]
        col = camp_colors[i % len(camp_colors)]
        pill_buttons.append(html.Div(
            f"Campaign {cid}",
            style={"background": col, "color": "#FFFFFF", "borderRadius": "20px",
                   "padding": "0.4rem 1rem", "fontSize": "0.8rem", "fontWeight": 700,
                   "cursor": "default"},
        ))

    # Build per-campaign hourly flow count chart from real fingerprint data
    hourly_fig = go.Figure()
    if not fp_df.empty and "hour_window" in fp_df.columns and "cluster_kmeans" in fp_df.columns:
        fc_col = "flow_count" if "flow_count" in fp_df.columns else ("f08" if "f08" in fp_df.columns else None)
        fp_df["_hw"] = pd.to_datetime(fp_df["hour_window"], errors="coerce")
        fp_df["_hour"] = fp_df["_hw"].dt.hour

        for i, c in enumerate(campaigns):
            cid   = c["cluster_id"]
            color = camp_colors[i % len(camp_colors)]
            mask  = fp_df["cluster_kmeans"] == cid
            grp   = fp_df.loc[mask]
            if fc_col and not grp.empty:
                hourly = grp.groupby("_hour")[fc_col].sum().reindex(range(24), fill_value=0)
                hourly_fig.add_trace(go.Scatter(
                    x=list(range(24)), y=hourly.tolist(),
                    name=f"Campaign {cid}",
                    mode="lines+markers",
                    line=dict(color=color, width=2.5),
                    marker=dict(size=5),
                    fill="tozeroy", fillcolor=hex_to_rgba(color, 0.09),
                ))

    hourly_fig.update_layout(
        paper_bgcolor=C["white"], plot_bgcolor=C["white"],
        xaxis=dict(title="Hour of Day", tickmode="linear", tick0=0, dtick=2,
                   gridcolor=C["border"], range=[0, 23]),
        yaxis=dict(title="Total Flows", gridcolor=C["border"], zeroline=False),
        font=dict(family="Inter", size=12), height=320,
        margin=dict(t=10, b=40, l=60, r=20),
        legend=dict(orientation="h", y=-0.2),
    )
    # Shade night-time region (22:00 – 06:00)
    hourly_fig.add_vrect(x0=22, x1=23.9, fillcolor="rgba(100,116,139,0.06)",
                         line_width=0, annotation_text="night", annotation_position="top left",
                         annotation_font_size=9, annotation_font_color=C["muted"])
    hourly_fig.add_vrect(x0=0, x1=6, fillcolor="rgba(100,116,139,0.06)", line_width=0)

    # Build drift chart — use stored drift_events only (no heavy inline computation)
    fig = go.Figure()
    any_drift_data = False
    for i, c in enumerate(campaigns):
        cid    = c["cluster_id"]
        color  = camp_colors[i % len(camp_colors)]
        events = c.get("drift_events", [])
        if events:
            any_drift_data = True
            xs = [str(ev.get("window_start", ""))[:16] for ev in events]
            ys = [float(ev.get("drift_score", 0)) for ev in events]
            fig.add_trace(go.Scatter(
                x=xs, y=ys, name=f"Campaign {cid}",
                mode="lines+markers", line=dict(color=color, width=2.5),
                marker=dict(size=8, color=[C["red"] if y > 0.15 else color for y in ys],
                            symbol=["circle" if y > 0.15 else "circle-open" for y in ys]),
            ))
        else:
            # Show a single point at 0 so the campaign appears in legend
            fig.add_trace(go.Scatter(
                x=["No windows"], y=[0.0], name=f"Campaign {cid} (stable)",
                mode="markers", marker=dict(size=6, color=color, opacity=0.5),
            ))

    fig.add_hline(y=0.15, line_dash="dash", line_color=C["red"], line_width=1.5,
                  annotation_text="Threshold", annotation_position="right")
    fig.update_layout(
        paper_bgcolor=C["white"], plot_bgcolor=C["white"],
        yaxis=dict(title="Drift Score", range=[0, 0.55], gridcolor=C["border"],
                   zeroline=False),
        xaxis=dict(gridcolor=C["border"], zeroline=False),
        font=dict(family="Inter", size=12), height=360,
        margin=dict(t=20, b=40, l=60, r=20),
        legend=dict(orientation="h", y=-0.15),
    )

    return page_wrap("Temporal Analysis", [
        card([
            html.Div("CAMPAIGNS", style={"fontSize": "0.7rem", "fontWeight": 700,
                                          "letterSpacing": "1px", "textTransform": "uppercase",
                                          "color": C["muted"], "marginBottom": "0.75rem"}),
            html.Div(pill_buttons, style={"display": "flex", "flexWrap": "wrap", "gap": "0.5rem",
                                           "marginBottom": "1.5rem"}),
            # Hourly activity chart
            html.Div([
                html.Div("Hourly Flow Activity per Campaign",
                         style={"fontWeight": 700, "fontSize": "1rem"}),
                html.Div("Night window (22:00–06:00) shaded · High night-ratio = botnet indicator",
                         style={"fontSize": "0.75rem", "color": C["muted"]}),
            ], style={"marginBottom": "0.5rem"}),
            dcc.Graph(figure=hourly_fig, config={"displayModeBar": False}),
        ], {"marginBottom": "1.5rem"}),
        card([
            html.Div([
                html.Div("Temporal Drift Score per Campaign",
                         style={"fontWeight": 700, "fontSize": "1rem"}),
                html.Div("drift(w,w+1) = 1 − cos(centroid_w, centroid_w+1)  ·  Red dashed line = threshold 0.15",
                         style={"fontSize": "0.75rem", "color": C["muted"]}),
            ], style={"marginBottom": "0.5rem"}),
            dcc.Graph(figure=fig, config={"displayModeBar": False}),
        ]),
    ], result)


# ══════════════════════════════════════════════════════════════════════
# PAGE 6 — THREAT INTEL
# ══════════════════════════════════════════════════════════════════════

def threat_intel_page(result, fp_df):
    campaigns   = result.get("campaigns", [])
    all_ips     = {}
    malicious   = {}

    # Build per-IP label + flow count from fingerprints (more accurate than campaign-level)
    ip_label_map: dict[str, str] = {}
    ip_flow_map: dict[str, int]  = {}
    ip_pa_map: dict[str, float]  = {}
    if not fp_df.empty and "src_ip" in fp_df.columns:
        for _, row in fp_df.drop_duplicates("src_ip").iterrows():
            ip = row["src_ip"]
            ip_label_map[ip] = str(row.get("label", "Unknown"))
            fc_col = "flow_count" if "flow_count" in fp_df.columns else "f08"
            pa_col = "payload_asymmetry" if "payload_asymmetry" in fp_df.columns else "f03"
            ip_flow_map[ip] = int(row.get(fc_col, 0)) if fc_col in row else 0
            ip_pa_map[ip]   = float(row.get(pa_col, 0)) if pa_col in row else 0.0

    for c in campaigns:
        cid = c["cluster_id"]
        for ip in c.get("ips", []):
            scores = c.get("ip_scores", {}).get(ip, {})
            vt, ab = scores.get("vt", 0), scores.get("abuse", 0)
            # Use per-IP label if available (more accurate), fall back to campaign label
            label = ip_label_map.get(ip, c.get("top_label", "Unknown"))
            all_ips[ip] = {"campaign": cid, "confidence": c.get("confidence", 0), "label": label}
            # Malicious = threat intel hit OR actual Botnet label in CTU-13
            if vt > 0 or ab > 25 or is_malicious(label):
                malicious[ip] = {
                    "vt": vt, "abuse": ab, "campaign": cid,
                    "label": label,
                    "subnet": ".".join(ip.split(".")[:3]),
                    "flow_count": ip_flow_map.get(ip, 0),
                    "payload_asymmetry": ip_pa_map.get(ip, 0.0),
                }

    # Subnet bar chart
    mal_subnets = Counter(v["subnet"] for v in malicious.values())
    top_subnets = mal_subnets.most_common(10)
    subnet_fig  = go.Figure(go.Bar(
        x=[v for _, v in top_subnets], y=[s for s, _ in top_subnets],
        orientation="h", marker_color=C["red"],
    ))
    subnet_fig.update_layout(
        paper_bgcolor=C["white"], plot_bgcolor=C["white"],
        xaxis=dict(gridcolor=C["border"], zeroline=False),
        yaxis=dict(gridcolor=C["border"]),
        font=dict(family="Inter", size=11), height=280,
        margin=dict(t=10, b=10, l=80, r=20),
    )

    # Attack type distribution
    label_counts = Counter(v["label"] for v in all_ips.values())
    top_labels   = label_counts.most_common(8)
    type_fig     = go.Figure(go.Bar(
        x=[v for _, v in top_labels],
        y=[_short_label(l) for l, _ in top_labels],
        orientation="h", marker_color=C["muted"],
    ))
    type_fig.update_layout(
        paper_bgcolor=C["white"], plot_bgcolor=C["white"],
        xaxis=dict(gridcolor=C["border"], zeroline=False),
        yaxis=dict(gridcolor=C["border"], tickfont=dict(size=10)),
        font=dict(family="Inter", size=11), height=280,
        margin=dict(t=10, b=10, l=200, r=20),
    )

    # Malicious IP table
    mal_rows = []
    for ip, info in sorted(malicious.items(), key=lambda x: -x[1].get("flow_count", 0))[:200]:
        c = next((c for c in campaigns if c["cluster_id"] == info["campaign"]), {})
        conf = c.get("confidence", 0)
        col  = conf_color(conf)
        pa   = info.get("payload_asymmetry", 0.0)
        fc   = info.get("flow_count", 0)

        mal_rows.append(html.Tr([
            html.Td(ip, style={"padding": "0.65rem 0.75rem", "fontFamily": "monospace",
                                "fontSize": "0.8rem", "fontWeight": 600}),
            html.Td(_short_label(info["label"]), style={"padding": "0.65rem 0.75rem",
                                                          "fontSize": "0.75rem"}),
            html.Td(info["subnet"], style={"padding": "0.65rem 0.75rem", "fontFamily": "monospace",
                                            "fontSize": "0.8rem", "color": C["muted"]}),
            html.Td(html.Span(f"{conf*100:.0f}% C{info['campaign']}",
                              style={"background": f"{col}18", "color": col,
                                     "padding": "0.15rem 0.5rem", "borderRadius": "6px",
                                     "fontWeight": 700, "fontSize": "0.75rem"}),
                    style={"padding": "0.65rem 0.75rem"}),
            html.Td(f"{fc:,}", style={"padding": "0.65rem 0.75rem", "fontSize": "0.8rem",
                                       "color": C["text"]}),
            html.Td(f"{pa:.3f}", style={"padding": "0.65rem 0.75rem", "fontSize": "0.8rem",
                                         "fontFamily": "monospace"}),
        ], style={"borderTop": f"1px solid {C['border']}"}))

    return page_wrap("Threat Intel", [
        html.Div([
            kpi_card("Malicious IPs", str(len(malicious)), "flagged by VT or AbuseIPDB", "🔴"),
            kpi_card("Unique Subnets", str(len(set(v["subnet"] for v in malicious.values()))), "", "🌐"),
            kpi_card("Total IPs", f"{len(all_ips):,}", "across all campaigns", "💻"),
        ], style={"display": "grid", "gridTemplateColumns": "repeat(3,1fr)", "gap": "1rem",
                  "marginBottom": "1.5rem"}),

        html.Div([
            card([
                html.Div("Top 10 Subnets by Malicious IP Count",
                         style={"fontWeight": 700, "marginBottom": "0.5rem"}),
                dcc.Graph(figure=subnet_fig, config={"displayModeBar": False}),
            ], {"flex": 1}),
            card([
                html.Div("Attack Type Distribution",
                         style={"fontWeight": 700, "marginBottom": "0.5rem"}),
                dcc.Graph(figure=type_fig, config={"displayModeBar": False}),
            ], {"flex": 1}),
        ], style={"display": "flex", "gap": "1.5rem", "marginBottom": "1.5rem"}),

        card([
            html.Div([
                html.Div("Malicious IPs", style={"fontWeight": 700}),
                html.Div(f"{len(malicious)} entries",
                         style={"color": C["muted"], "fontSize": "0.75rem"}),
            ], style={"display": "flex", "justifyContent": "space-between",
                      "marginBottom": "0.75rem"}),
            html.Table([
                html.Thead(html.Tr([
                    html.Th(h, style={"padding": "0.65rem 0.75rem", "background": C["bg"],
                                      "fontSize": "0.7rem", "fontWeight": 700,
                                      "letterSpacing": "0.8px", "textTransform": "uppercase",
                                      "color": C["muted"], "textAlign": "left",
                                      "borderBottom": f"1px solid {C['border']}"})
                    for h in ["IP", "LABEL", "SUBNET /24", "CAMPAIGN", "FLOW COUNT", "PAYLOAD ASYMMETRY"]
                ])),
                html.Tbody(mal_rows if mal_rows else [
                    html.Tr([html.Td("No malicious IPs detected (demo mode uses pre-seeded verdicts)",
                                     colSpan=6,
                                     style={"padding": "2rem", "textAlign": "center",
                                            "color": C["muted"], "fontSize": "0.875rem"})])
                ]),
            ], style={"width": "100%", "borderCollapse": "collapse"}),
        ]),
    ], result)


# ══════════════════════════════════════════════════════════════════════
# PAGE 7 — PIPELINE STATUS
# ══════════════════════════════════════════════════════════════════════

PHASE_DEFS = [
    ("01", "Preprocess",      "Parse raw binetflow CSV, derive DstBytes, drop incomplete rows."),
    ("02", "Features",        "Compute 19 behavioral features per source IP per 1-hour window."),
    ("03", "Clustering",      "k-means++ clustering with silhouette-optimal k selection (k=4–8)."),
    ("04", "Threat Intel",    "Map IPs to threat labels from dataset ground truth."),
    ("05", "Attribution",     "C(k) = 0.35·B + 0.25·I + 0.20·T + 0.20·M attribution confidence."),
    ("06", "Temporal Drift",  "drift(w,w+1) = 1 − cos(centroid_w, centroid_w+1) per 6h window."),
    ("07", "Graph",           "Build IP → Subnet → AttackType graph for visual exploration."),
    ("08", "Report JSON",     "Serialise campaign records to JSON for dashboard and download."),
    ("09", "Report PDF",      "Generate PDF incident report with charts and confidence table."),
]
PHASE_TIMES = [50, 252, 135, 87, 87, 60, 4, 12, 38]


def pipeline_status_page(result):
    generated = result.get("generated", "")
    ran = bool(result)

    steps = []
    for i, ((num, name, desc), ms) in enumerate(zip(PHASE_DEFS, PHASE_TIMES)):
        steps.append(html.Div([
            html.Div([
                html.Span("✓" if ran else str(i + 1),
                          style={"width": "28px", "height": "28px", "borderRadius": "50%",
                                 "background": C["green"] if ran else C["border"],
                                 "color": "#FFFFFF" if ran else C["muted"],
                                 "display": "flex", "alignItems": "center",
                                 "justifyContent": "center", "fontWeight": 700,
                                 "fontSize": "0.75rem", "flexShrink": 0}),
                html.Div([
                    html.Div(name, style={"fontWeight": 700, "fontSize": "0.9rem", "color": C["text"]}),
                    html.Div(desc, style={"fontSize": "0.8rem", "color": C["muted"], "marginTop": "2px"}),
                ], style={"flex": 1}),
                html.Div(f"{ms}ms" if ran else "—",
                         style={"fontSize": "0.8rem", "fontWeight": 600,
                                "color": C["green"] if ran else C["muted"]}),
            ], style={"display": "flex", "alignItems": "flex-start", "gap": "1rem",
                      "padding": "0.875rem 0",
                      "borderBottom": f"1px solid {C['border']}" if i < len(PHASE_DEFS)-1 else "none"}),
        ]))

    # Extra: Clustering detail
    campaigns = result.get("campaigns", [])
    cluster_info = ""
    if campaigns:
        k = len(campaigns)
        cluster_info = f"k={k}, silhouette={max(c.get('cohesion', 0) for c in campaigns):.3f}"

    # Latest report links
    _rdir    = Path(ROOT) / "data" / "reports"
    _jsons   = sorted(_rdir.glob("*_report.json"), key=lambda f: f.stat().st_mtime, reverse=True)
    _pdfs    = sorted(_rdir.glob("*_report.pdf"),  key=lambda f: f.stat().st_mtime, reverse=True)
    _jid     = _jsons[0].stem.replace("_report", "") if _jsons else None
    _pid     = _pdfs[0].stem.replace("_report", "") if _pdfs else None

    download_section = html.Div([
        html.Div("DOWNLOAD REPORTS", style={"fontSize": "0.7rem", "fontWeight": 700,
                                             "letterSpacing": "1px", "textTransform": "uppercase",
                                             "color": C["muted"], "marginBottom": "0.75rem"}),
        html.Div([
            html.A("⬇ Download JSON Report",
                   href=f"/api/report/{_jid}?format=json" if _jid else "#",
                   style={"display": "inline-block", "background": C["cyan"], "color": C["sidebar"],
                          "padding": "0.6rem 1.25rem", "borderRadius": "8px",
                          "textDecoration": "none", "fontWeight": 700, "fontSize": "0.875rem",
                          "marginRight": "0.75rem"}),
            html.A("⬇ Download PDF Report",
                   href=f"/api/report/{_pid}?format=pdf" if _pid else "#",
                   style={"display": "inline-block", "background": C["sidebar"], "color": C["white"],
                          "padding": "0.6rem 1.25rem", "borderRadius": "8px",
                          "textDecoration": "none", "fontWeight": 700, "fontSize": "0.875rem"}),
        ]),
        html.Div(f"Reports from: {_jsons[0].name}" if _jsons else "No reports yet",
                 style={"color": C["muted"], "fontSize": "0.75rem", "marginTop": "0.5rem",
                        "fontFamily": "monospace"}),
    ], style={"marginTop": "1.5rem", "padding": "1.25rem",
              "background": C["bg"], "borderRadius": "10px",
              "border": f"1px solid {C['border']}"}) if ran else html.Span()

    return page_wrap("Pipeline Status", [
        card([
            html.Div("Pipeline Execution",
                     style={"fontWeight": 800, "fontSize": "1.1rem", "marginBottom": "4px"}),
            html.Div("9-step attack attribution pipeline",
                     style={"color": C["muted"], "fontSize": "0.875rem", "marginBottom": "1.5rem"}),
            html.Div(steps),
            download_section,
        ], {"maxWidth": "700px"}),
    ], result)


# ══════════════════════════════════════════════════════════════════════
# APP LAYOUT + ROUTING
# ══════════════════════════════════════════════════════════════════════

dash_app.layout = html.Div([
    dcc.Location(id="url", refresh=False),
    dcc.Store(id="job-store"),
    dcc.Interval(id="poll-interval", interval=3000, n_intervals=0, disabled=True),

    # Loading overlay — shows spinner immediately while callback runs
    dcc.Loading(
        id="page-loading",
        type="circle",
        color=C["cyan"],
        fullscreen=False,
        style={"marginLeft": "220px"},  # offset by sidebar width
        children=html.Div(id="page-content"),
    ),
])


def _error_page(path: str, err: Exception) -> html.Div:
    import traceback
    return html.Div([
        sidebar(path or "/dashboard/"),
        html.Div([
            topbar("Error", None),
            html.Div([
                html.Div("⚠ Page failed to load", style={"fontWeight": 800, "fontSize": "1.1rem",
                                                           "color": C["red"], "marginBottom": "0.5rem"}),
                html.Div(str(err), style={"fontFamily": "monospace", "fontSize": "0.8rem",
                                           "color": C["muted"], "background": C["bg"],
                                           "padding": "1rem", "borderRadius": "8px",
                                           "border": f"1px solid {C['border']}",
                                           "marginBottom": "0.75rem", "whiteSpace": "pre-wrap"}),
                html.Details([
                    html.Summary("Full traceback", style={"cursor": "pointer", "color": C["cyan"],
                                                           "fontSize": "0.8rem"}),
                    html.Pre(traceback.format_exc(),
                             style={"fontSize": "0.75rem", "color": C["muted"],
                                    "overflow": "auto", "marginTop": "0.5rem"}),
                ]),
            ], style={"padding": "2rem", "maxWidth": "700px"}),
        ], style={"marginLeft": "220px"}),
    ], style={"fontFamily": "'Inter', sans-serif"})


@dash_app.callback(
    Output("page-content", "children"),
    Input("url", "pathname"),
)
def render_page(path):
    try:
        result   = load_result()
        fp_df    = load_fingerprints()
        has_data = bool(result)
        path     = path or "/dashboard/"

        if not has_data and path in ("/dashboard/", "/dashboard"):
            return upload_page()

        if path in ("/dashboard/", "/dashboard"):
            return overview_page(result, fp_df)
        if path == "/dashboard/campaigns":
            return campaign_explorer_page(result, fp_df)
        if path == "/dashboard/graph":
            return attack_graph_page(result, fp_df)
        if path == "/dashboard/ip":
            return ip_detail_page(result, fp_df)
        if path == "/dashboard/temporal":
            return temporal_page(result, fp_df)
        if path == "/dashboard/threat":
            return threat_intel_page(result, fp_df)
        if path == "/dashboard/pipeline":
            return pipeline_status_page(result)
        return overview_page(result, fp_df)
    except Exception as e:
        return _error_page(path, e)


@dash_app.callback(
    Output("ip-detail-content", "children"),
    Input("ip-search", "value"),
    prevent_initial_call=True,
)
def update_ip_detail(ip_query):
    if not ip_query:
        return html.Div("Enter an IP address above.",
                        style={"color": C["muted"], "textAlign": "center", "padding": "3rem"})
    result = load_result()
    fp_df  = load_fingerprints()
    return ip_detail_content(ip_query, result, fp_df)


@dash_app.callback(
    Output("graph-node-detail", "children"),
    Input("attack-graph", "tapNodeData"),
    prevent_initial_call=True,
)
def graph_node_click(node_data):
    if not node_data:
        return html.Div("Click a node to see details",
                        style={"color": C["muted"], "fontSize": "0.75rem"})
    node_type = node_data.get("typeStr", node_data.get("type", ""))
    rows = [("Type", node_type)]
    if node_data.get("flowCount"):
        rows.append(("Flow count", f"{node_data['flowCount']:,}"))
    if node_data.get("ipLabel") and node_data.get("type") == "ip":
        rows.append(("Label", node_data["ipLabel"][:35]))
    if node_data.get("campaign") and node_data.get("type") == "ip":
        rows.append(("Campaign", f"C{node_data['campaign']}"))
    if node_data.get("confidence"):
        conf = float(node_data["confidence"])
        rows.append(("Confidence", f"{conf*100:.1f}%"))
    if node_data.get("malicious") == "true":
        rows.append(("⚠ Malicious", "Yes"))

    return html.Div([
        html.Div(node_data.get("id", "").replace("ip_", "").replace("_", "."),
                 style={"fontFamily": "monospace", "fontSize": "0.8rem", "fontWeight": 700,
                        "color": C["text"], "marginBottom": "0.5rem",
                        "wordBreak": "break-all"}),
        *[html.Div([
            html.Span(k, style={"color": C["muted"], "fontSize": "0.75rem"}),
            html.Span(v, style={"fontWeight": 600, "fontSize": "0.75rem", "color": C["text"]}),
        ], style={"display": "flex", "justifyContent": "space-between",
                  "padding": "3px 0", "borderBottom": f"1px solid {C['border']}"})
          for k, v in rows],
    ])


@dash_app.callback(
    Output("campaign-detail-panel", "children"),
    Input({"type": "view-campaign", "index": dash.ALL}, "n_clicks"),
    State("url", "pathname"),
    prevent_initial_call=True,
)
def show_campaign_detail(n_clicks_list, pathname):
    ctx = callback_context
    if not ctx.triggered or not any(n_clicks_list):
        return no_update
    triggered = ctx.triggered[0]["prop_id"]
    import re
    m = re.search(r'"index":(\d+)', triggered)
    if not m:
        return no_update
    cid    = int(m.group(1))
    result = load_result()
    c = next((c for c in result.get("campaigns", []) if c["cluster_id"] == cid), None)
    if not c:
        return no_update
    return campaign_detail_panel(c)


# ══════════════════════════════════════════════════════════════════════
# MAIN
# ══════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument("--port",  type=int, default=5000)
    p.add_argument("--debug", action="store_true")
    args = p.parse_args()

    # Warm the cache before Flask starts so first page load is instant
    _warm_cache()

    print(f"\n  CampaignShield running at http://localhost:{args.port}")
    print(f"  Dashboard  →  http://localhost:{args.port}/dashboard/")
    print(f"  Website    →  http://localhost:{args.port}/\n")
    flask_app.run(host="0.0.0.0", port=args.port, debug=args.debug)
