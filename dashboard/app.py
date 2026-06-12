"""
CampaignShield — Plotly Dash Dashboard
Mounted on Flask at /dashboard.
Tabs: Overview | Attack Graph | Factor Heatmap | Temporal Replay | Reports
"""

import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import dash
from dash import dcc, html, Input, Output, callback
import plotly.graph_objects as go
import plotly.express as px
import pandas as pd
import numpy as np

# ── Colour constants ──
CYAN  = "#00D4AA"
DARK  = "#0A0F1E"
DARK2 = "#111827"
LIGHT = "#F4F6F9"
WHITE = "#FFFFFF"
MUTED = "#6B7280"

# ── App init ──
app = dash.Dash(
    __name__,
    requests_pathname_prefix="/dashboard/",
    suppress_callback_exceptions=True,
    title="CampaignShield",
    external_stylesheets=["https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700;800&display=swap"],
)

# ── Helper: load campaigns from DB (fallback to mock if DB unavailable) ──
def _load_campaigns() -> pd.DataFrame:
    try:
        from database.db import get_session, Campaign, CampaignIP
        session = get_session()
        rows = session.query(Campaign).order_by(Campaign.confidence.desc()).all()
        session.close()
        if not rows:
            raise ValueError("empty")
        return pd.DataFrame([{
            "id": r.id, "cluster_id": r.cluster_id, "ip_count": r.ip_count,
            "cohesion": r.cohesion or 0, "infra_overlap": r.infra_overlap or 0,
            "timing_corr": r.timing_corr or 0, "threat_match": r.threat_match or 0,
            "confidence": r.confidence or 0, "drift_flagged": bool(r.drift_flagged),
            "job_id": r.job_id,
        } for r in rows])
    except Exception:
        return _mock_campaigns()


def _mock_campaigns() -> pd.DataFrame:
    np.random.seed(42)
    records = []
    for i in range(5):
        B = np.random.uniform(0.55, 0.95)
        I = np.random.uniform(0.3, 0.9)
        T = np.random.uniform(0.2, 0.85)
        M = np.random.uniform(0.0, 1.0)
        C = 0.35*B + 0.25*I + 0.20*T + 0.20*M
        records.append({
            "id": i+1, "cluster_id": i, "ip_count": np.random.randint(3, 25),
            "cohesion": round(B,3), "infra_overlap": round(I,3),
            "timing_corr": round(T,3), "threat_match": round(M,3),
            "confidence": round(C,3), "drift_flagged": bool(i % 2 == 0),
            "job_id": "demo",
        })
    return pd.DataFrame(records)


# ── Layout ──
app.layout = html.Div(style={"fontFamily": "'Inter', sans-serif", "background": LIGHT, "minHeight": "100vh"}, children=[

    # Header
    html.Div(style={
        "background": DARK, "padding": "1rem 2rem",
        "display": "flex", "alignItems": "center", "justifyContent": "space-between",
    }, children=[
        html.Div([
            html.Span("Campaign", style={"color": WHITE, "fontWeight": 800, "fontSize": "1.2rem"}),
            html.Span("Shield", style={"color": CYAN, "fontWeight": 800, "fontSize": "1.2rem"}),
            html.Span(" | Dashboard", style={"color": MUTED, "fontSize": "0.875rem", "marginLeft": "0.5rem"}),
        ]),
        html.A("← Back to Home", href="/", style={"color": MUTED, "fontSize": "0.8rem", "textDecoration": "none"}),
    ]),

    # Tabs
    dcc.Tabs(
        id="tabs",
        value="overview",
        style={"background": DARK2, "borderBottom": "none"},
        colors={"border": DARK2, "primary": CYAN, "background": DARK2},
        children=[
            dcc.Tab(label="📊 Overview",       value="overview",  style=_tab_style(), selected_style=_tab_selected()),
            dcc.Tab(label="🕸️ Attack Graph",   value="graph",     style=_tab_style(), selected_style=_tab_selected()),
            dcc.Tab(label="🌡️ Factor Heatmap", value="heatmap",   style=_tab_style(), selected_style=_tab_selected()),
            dcc.Tab(label="⏱️ Temporal Replay", value="temporal",  style=_tab_style(), selected_style=_tab_selected()),
            dcc.Tab(label="📄 Reports",         value="reports",   style=_tab_style(), selected_style=_tab_selected()),
        ],
    ),

    # Tab content
    html.Div(id="tab-content", style={"padding": "2rem"}),

    # Auto-refresh interval
    dcc.Interval(id="refresh", interval=30_000, n_intervals=0),
])


def _tab_style():
    return {
        "background": DARK2, "color": MUTED, "border": "none",
        "padding": "0.75rem 1.5rem", "fontSize": "0.875rem", "fontWeight": 600,
    }

def _tab_selected():
    return {
        "background": DARK, "color": WHITE, "border": "none",
        "borderBottom": f"2px solid {CYAN}", "padding": "0.75rem 1.5rem",
        "fontSize": "0.875rem", "fontWeight": 700,
    }


@app.callback(Output("tab-content", "children"), Input("tabs", "value"), Input("refresh", "n_intervals"))
def render_tab(tab, _):
    df = _load_campaigns()
    if tab == "overview":   return _overview_tab(df)
    if tab == "graph":      return _graph_tab(df)
    if tab == "heatmap":    return _heatmap_tab(df)
    if tab == "temporal":   return _temporal_tab(df)
    if tab == "reports":    return _reports_tab(df)
    return html.Div("Unknown tab")


# ── Overview ──
def _overview_tab(df: pd.DataFrame):
    cards = []
    for _, row in df.iterrows():
        conf = row["confidence"]
        color = CYAN if conf >= 0.6 else "#F59E0B" if conf >= 0.4 else "#EF4444"
        cards.append(html.Div(style={
            "background": WHITE, "borderRadius": "14px", "padding": "1.5rem",
            "borderLeft": f"4px solid {color}", "boxShadow": "0 2px 12px rgba(0,0,0,0.05)",
        }, children=[
            html.Div(f"Campaign C{int(row['cluster_id'])}", style={"fontWeight": 800, "fontSize": "1rem", "marginBottom": "0.5rem"}),
            html.Div(f"Confidence: {conf:.2f}", style={"color": color, "fontWeight": 700, "fontSize": "1.5rem", "marginBottom": "0.75rem"}),
            html.Div([
                html.Span(f"IPs: {int(row['ip_count'])}", style={"marginRight": "1rem", "color": MUTED, "fontSize": "0.8rem"}),
                html.Span("DRIFT" if row["drift_flagged"] else "stable",
                          style={"color": "#EF4444" if row["drift_flagged"] else CYAN,
                                 "fontWeight": 700, "fontSize": "0.75rem"}),
            ]),
        ]))

    bar_fig = go.Figure(go.Bar(
        x=[f"C{int(r['cluster_id'])}" for _, r in df.iterrows()],
        y=df["confidence"].tolist(),
        marker_color=[CYAN if v >= 0.6 else "#F59E0B" if v >= 0.4 else "#EF4444" for v in df["confidence"]],
        text=[f"{v:.2f}" for v in df["confidence"]], textposition="outside",
    ))
    bar_fig.update_layout(
        title="Campaign Confidence Scores", paper_bgcolor=WHITE, plot_bgcolor=WHITE,
        yaxis=dict(range=[0, 1.1], title="C(k)"), xaxis_title="Campaign",
        font=dict(family="Inter"), height=300,
        margin=dict(t=40, b=20, l=40, r=20),
    )

    return html.Div([
        html.Div(style={"display": "grid", "gridTemplateColumns": "repeat(auto-fill, minmax(220px, 1fr))", "gap": "1rem", "marginBottom": "2rem"}, children=cards),
        dcc.Graph(figure=bar_fig),
    ])


# ── Attack Graph ──
def _graph_tab(df: pd.DataFrame):
    nodes = []
    edges = []
    for _, row in df.iterrows():
        cid   = f"C{int(row['cluster_id'])}"
        color = CYAN if row["confidence"] >= 0.6 else "#F59E0B"
        nodes.append({"data": {"id": cid, "label": cid, "size": 40, "color": color}})
        for i in range(min(5, int(row["ip_count"]))):
            ip_id = f"ip_{int(row['cluster_id'])}_{i}"
            nodes.append({"data": {"id": ip_id, "label": f"IP {i+1}", "size": 20, "color": "#6B7280"}})
            edges.append({"data": {"source": cid, "target": ip_id}})

    try:
        import dash_cytoscape as cyto
        return html.Div([
            html.P("Campaign → IP attack graph. Node size reflects cluster membership.",
                   style={"color": MUTED, "fontSize": "0.875rem", "marginBottom": "1rem"}),
            cyto.Cytoscape(
                id="cytoscape",
                layout={"name": "cose"},
                style={"width": "100%", "height": "500px", "background": DARK},
                elements=nodes + edges,
                stylesheet=[
                    {"selector": "node", "style": {"label": "data(label)", "color": WHITE,
                     "background-color": "data(color)", "font-size": 10}},
                    {"selector": "edge", "style": {"line-color": "#374151", "width": 1}},
                ],
            ),
        ])
    except ImportError:
        return html.Div("Install dash-cytoscape for the attack graph view.", style={"color": MUTED, "padding": "2rem"})


# ── Factor Heatmap ──
def _heatmap_tab(df: pd.DataFrame):
    factors = ["cohesion", "infra_overlap", "timing_corr", "threat_match", "confidence"]
    labels  = ["B(k) Cohesion", "I(k) Infra", "T(k) Timing", "M(k) Threat Intel", "C(k) Confidence"]
    z = df[factors].values.T.tolist()
    x = [f"C{int(r['cluster_id'])}" for _, r in df.iterrows()]

    fig = go.Figure(go.Heatmap(
        z=z, x=x, y=labels,
        colorscale=[[0, "#1F2937"], [0.5, "#065F46"], [1, CYAN]],
        zmin=0, zmax=1,
        text=[[f"{v:.2f}" for v in row] for row in z],
        texttemplate="%{text}", textfont={"size": 11},
    ))
    fig.update_layout(
        title="Factor Scores per Campaign", paper_bgcolor=WHITE,
        font=dict(family="Inter"), height=380, margin=dict(t=40, b=20, l=120, r=20),
    )
    return dcc.Graph(figure=fig)


# ── Temporal Replay ──
def _temporal_tab(df: pd.DataFrame):
    hours = list(range(24))
    traces = []
    for _, row in df.iterrows():
        cid = f"C{int(row['cluster_id'])}"
        y = [abs(np.sin((h + row["cluster_id"]) * 0.5) * row["confidence"] * 100) for h in hours]
        traces.append(go.Scatter(x=hours, y=y, name=cid, mode="lines+markers",
                                 line=dict(width=2)))

    fig = go.Figure(traces)
    fig.update_layout(
        title="Hourly Activity Profile per Campaign (demo)", paper_bgcolor=WHITE, plot_bgcolor=LIGHT,
        xaxis_title="Hour of Day", yaxis_title="Flow Count (normalised)",
        font=dict(family="Inter"), height=380, margin=dict(t=40, b=40, l=60, r=20),
    )
    return dcc.Graph(figure=fig)


# ── Reports ──
def _reports_tab(df: pd.DataFrame):
    rows = []
    for _, row in df.iterrows():
        cid = int(row["cluster_id"])
        db_id = int(row["id"])
        rows.append(html.Tr([
            html.Td(f"C{cid}", style={"fontWeight": 700}),
            html.Td(f"{row['confidence']:.2f}", style={"color": CYAN, "fontWeight": 700}),
            html.Td(str(int(row["ip_count"]))),
            html.Td("YES" if row["drift_flagged"] else "no",
                    style={"color": "#EF4444" if row["drift_flagged"] else MUTED}),
            html.Td(html.A("JSON", href=f"/api/report/{db_id}?format=json",
                           style={"color": CYAN, "marginRight": "1rem"})),
            html.Td(html.A("PDF", href=f"/api/report/{db_id}?format=pdf",
                           style={"color": CYAN})),
        ]))

    return html.Div([
        html.Table(
            style={"width": "100%", "borderCollapse": "collapse", "background": WHITE, "borderRadius": "12px", "overflow": "hidden"},
            children=[
                html.Thead(html.Tr([
                    html.Th(h, style={"background": DARK, "color": WHITE, "padding": "0.875rem 1rem",
                                      "textAlign": "left", "fontSize": "0.8rem"})
                    for h in ["Campaign", "Confidence", "IPs", "Drift", "JSON", "PDF"]
                ])),
                html.Tbody(rows),
            ]
        ),
        html.Div(html.A("Run Demo Pipeline →", href="/api/run/demo",
                        style={"color": CYAN, "fontWeight": 700, "textDecoration": "none"}),
                 style={"marginTop": "1.5rem"}),
    ])


if __name__ == "__main__":
    app.run(debug=True, port=8050)
