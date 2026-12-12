"""IncidentIQ — Intelligent Incident Management and Root Cause Analysis Platform."""

from __future__ import annotations

import hashlib
import html
import os
from pathlib import Path
from typing import Dict

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from incidentiq.demo_data import generate_demo_log_text, write_sample_datasets
from incidentiq.detector import DetectionResult, Incident, analyze_logs
from incidentiq.parser import ParseResult, parse_logs
from incidentiq.rca_engine import IncidentRCA, generate_executive_summary, generate_incident_rca
from incidentiq.reporter import build_incidents_csv, build_json_report, build_markdown_report

st.set_page_config(
    page_title="IncidentIQ | Intelligent Incident & RCA Platform",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Ensure bundled sample_data exists on startup
APP_DIR = Path(__file__).resolve().parent
SAMPLE_DIR = APP_DIR / "sample_data"
if not (SAMPLE_DIR / "prod_outage_sample.log").exists():
    write_sample_datasets(APP_DIR)

SEVERITY_COLORS = {
    "Critical": "#EF4444",
    "High": "#F59E0B",
    "Medium": "#38BDF8",
    "Low": "#10B981",
}

LEVEL_COLORS = {
    "CRITICAL": "#EF4444",
    "ERROR": "#FB7185",
    "WARN": "#F59E0B",
    "INFO": "#38BDF8",
    "DEBUG": "#64748B",
}

CUSTOM_CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap');

:root {
    --bg-deep: #060B18;
    --bg-panel: #0F172A;
    --bg-card: #131F38;
    --border-subtle: rgba(56, 189, 248, 0.16);
    --text-main: #E2E8F0;
    --text-muted: #94A3B8;
    --accent-cyan: #38BDF8;
    --accent-indigo: #818CF8;
}

html, body, [class*="css"] {
    font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
}

code, pre, .mono {
    font-family: 'JetBrains Mono', monospace !important;
}

.stApp {
    background: radial-gradient(circle at 15% 0%, #101D3B 0%, #060B18 55%, #050914 100%);
    color: var(--text-main);
}

section[data-testid="stSidebar"] {
    background: linear-gradient(180deg, #0B1224 0%, #070D1B 100%);
    border-right: 1px solid var(--border-subtle);
}

.iq-header {
    background: linear-gradient(135deg, rgba(19, 31, 56, 0.95) 0%, rgba(15, 23, 42, 0.9) 100%);
    border: 1px solid rgba(56, 189, 248, 0.24);
    border-radius: 14px;
    padding: 1.15rem 1.5rem;
    margin-bottom: 1.1rem;
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 1rem;
    box-shadow: 0 12px 32px rgba(2, 6, 23, 0.55);
}

.iq-brand-title {
    font-size: 1.55rem;
    font-weight: 800;
    letter-spacing: -0.02em;
    background: linear-gradient(90deg, #F8FAFC 0%, #38BDF8 65%, #818CF8 100%);
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
    margin: 0;
}

.iq-brand-sub {
    color: #94A3B8;
    font-size: 0.88rem;
    margin-top: 0.2rem;
}

.iq-pill-row {
    display: flex;
    gap: 0.5rem;
    flex-wrap: wrap;
    align-items: center;
}

.iq-pill {
    font-size: 0.76rem;
    font-weight: 600;
    padding: 0.32rem 0.72rem;
    border-radius: 999px;
    background: rgba(15, 23, 42, 0.85);
    border: 1px solid rgba(148, 163, 184, 0.28);
    color: #CBD5E1;
}

.iq-pill-cyan {
    border-color: rgba(56, 189, 248, 0.45);
    color: #7DD3FC;
    background: rgba(56, 189, 248, 0.1);
}

.iq-pill-green {
    border-color: rgba(16, 185, 129, 0.45);
    color: #6EE7B7;
    background: rgba(16, 185, 129, 0.1);
}

.iq-kpi-card {
    background: linear-gradient(180deg, rgba(19, 31, 56, 0.92) 0%, rgba(15, 23, 42, 0.92) 100%);
    border: 1px solid rgba(56, 189, 248, 0.16);
    border-radius: 12px;
    padding: 0.95rem 1.05rem;
    box-shadow: 0 6px 20px rgba(2, 6, 23, 0.4);
    height: 100%;
}

.iq-kpi-label {
    font-size: 0.74rem;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: #94A3B8;
    font-weight: 600;
}

.iq-kpi-value {
    font-size: 1.7rem;
    font-weight: 800;
    color: #F8FAFC;
    margin: 0.25rem 0 0.15rem 0;
    line-height: 1.15;
}

.iq-kpi-sub {
    font-size: 0.76rem;
    color: #94A3B8;
}

.iq-card {
    background: rgba(15, 23, 42, 0.85);
    border: 1px solid rgba(56, 189, 248, 0.16);
    border-radius: 12px;
    padding: 1.1rem 1.25rem;
    margin-bottom: 1rem;
}

.iq-badge {
    display: inline-block;
    padding: 0.2rem 0.6rem;
    border-radius: 6px;
    font-size: 0.74rem;
    font-weight: 700;
    letter-spacing: 0.03em;
    text-transform: uppercase;
}

.iq-sev-Critical { background: rgba(239, 68, 68, 0.16); color: #FCA5A5; border: 1px solid rgba(239, 68, 68, 0.45); }
.iq-sev-High     { background: rgba(245, 158, 11, 0.16); color: #FCD34D; border: 1px solid rgba(245, 158, 11, 0.45); }
.iq-sev-Medium   { background: rgba(56, 189, 248, 0.16); color: #7DD3FC; border: 1px solid rgba(56, 189, 248, 0.45); }
.iq-sev-Low      { background: rgba(16, 185, 129, 0.16); color: #6EE7B7; border: 1px solid rgba(16, 185, 129, 0.45); }

.iq-hyp-box {
    background: rgba(17, 29, 53, 0.85);
    border-left: 3px solid #38BDF8;
    border-radius: 8px;
    padding: 0.75rem 1rem;
    margin-bottom: 0.65rem;
}

.iq-disclaimer {
    background: rgba(245, 158, 11, 0.09);
    border: 1px solid rgba(245, 158, 11, 0.35);
    color: #FDE68A;
    border-radius: 8px;
    padding: 0.65rem 0.9rem;
    font-size: 0.82rem;
    margin-bottom: 0.85rem;
}

.iq-terminal {
    background: #040812;
    border: 1px solid rgba(148, 163, 184, 0.22);
    border-radius: 8px;
    padding: 0.8rem 1rem;
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.78rem;
    color: #CBD5E1;
    overflow-x: auto;
    white-space: pre-wrap;
    line-height: 1.5;
}

.stTabs [data-baseweb="tab-list"] {
    gap: 0.4rem;
    background: rgba(15, 23, 42, 0.65);
    padding: 0.35rem;
    border-radius: 10px;
    border: 1px solid rgba(56, 189, 248, 0.14);
}

.stTabs [data-baseweb="tab"] {
    border-radius: 8px;
    padding: 0.45rem 0.95rem;
    color: #94A3B8;
    font-weight: 600;
}

.stTabs [aria-selected="true"] {
    background: rgba(56, 189, 248, 0.16) !important;
    color: #F8FAFC !important;
}
</style>
"""
st.markdown(CUSTOM_CSS, unsafe_allow_html=True)


def _plotly_dark_layout(fig: go.Figure, height: int = 350, title: str = "") -> go.Figure:
    fig.update_layout(
        title=dict(text=title, font=dict(size=14, color="#E2E8F0")) if title else None,
        height=height,
        paper_bgcolor="rgba(15, 23, 42, 0.0)",
        plot_bgcolor="rgba(11, 18, 36, 0.55)",
        font=dict(family="Inter, sans-serif", color="#CBD5E1", size=12),
        margin=dict(l=16, r=16, t=44 if title else 20, b=16),
        legend=dict(bgcolor="rgba(15, 23, 42, 0.55)", bordercolor="rgba(148,163,184,0.2)", borderwidth=1),
        xaxis=dict(gridcolor="rgba(148, 163, 184, 0.1)", zerolinecolor="rgba(148, 163, 184, 0.15)"),
        yaxis=dict(gridcolor="rgba(148, 163, 184, 0.1)", zerolinecolor="rgba(148, 163, 184, 0.15)"),
    )
    return fig


def _run_pipeline(raw_bytes: bytes | str, filename: str, mask_ips: bool, gemini_key: str, use_gemini: bool):
    parse_res: ParseResult = parse_logs(raw_bytes, filename=filename, mask_ips=mask_ips)
    detection: DetectionResult = analyze_logs(parse_res.df)
    rcas: Dict[str, IncidentRCA] = {
        inc.incident_id: generate_incident_rca(inc, gemini_api_key=gemini_key, use_gemini=use_gemini)
        for inc in detection.incidents
    }
    exec_summary = generate_executive_summary(detection, rcas, gemini_api_key=gemini_key, use_gemini=use_gemini)
    return parse_res, detection, rcas, exec_summary


def _render_kpi_card(label: str, value: str, sub: str, accent: str = "#F8FAFC") -> str:
    return (
        f'<div class="iq-kpi-card">'
        f'<div class="iq-kpi-label">{html.escape(label)}</div>'
        f'<div class="iq-kpi-value" style="color:{accent};">{html.escape(value)}</div>'
        f'<div class="iq-kpi-sub">{html.escape(sub)}</div>'
        f"</div>"
    )


# ---------------- Session State & Ingestion Callbacks ----------------
def _init_session_state() -> None:
    defaults = {
        "source_name": None,
        "raw_content": None,
        "active_mode": None,  # "demo" | "upload" | "sample" | None
        "uploaded_sig": None,
        "uploader_nonce": 0,
        "sample_nonce": 0,
        "dataset_version": 0,
    }
    for key, val in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = val


def _bump_dataset_version() -> None:
    st.session_state.dataset_version += 1


def _activate_demo() -> None:
    st.session_state.uploader_nonce += 1
    st.session_state.sample_nonce += 1
    st.session_state.uploaded_sig = None
    st.session_state.active_mode = "demo"
    st.session_state.source_name = "production_demo_outage.log"
    st.session_state.raw_content = generate_demo_log_text(seed=42)
    _bump_dataset_version()


def _on_file_upload() -> None:
    st.session_state.sample_nonce += 1
    st.session_state.uploaded_sig = None


def _on_sample_change() -> None:
    choice = st.session_state.get(f"sample_select_{st.session_state.sample_nonce}", "None")
    st.session_state.uploader_nonce += 1
    st.session_state.uploaded_sig = None
    if choice == "None":
        st.session_state.active_mode = None
        st.session_state.source_name = None
        st.session_state.raw_content = None
    else:
        sample_path = SAMPLE_DIR / choice
        if sample_path.exists():
            st.session_state.active_mode = "sample"
            st.session_state.source_name = choice
            st.session_state.raw_content = sample_path.read_bytes()
    _bump_dataset_version()


_init_session_state()

def _get_configured_gemini_key() -> str:
    env_val = os.environ.get("GEMINI_API_KEY", "").strip()
    if env_val:
        return env_val
    try:
        return str(st.secrets.get("GEMINI_API_KEY", "")).strip()
    except Exception:
        return ""


# ---------------- Sidebar ----------------
with st.sidebar:
    st.markdown("## 🛡️ IncidentIQ")
    st.caption("Intelligent Incident & Root Cause Analysis")

    st.markdown("### 1. Log Ingestion")
    st.button(
        "⚡ Launch Production Demo",
        type="primary",
        width="stretch",
        key="sidebar_demo_btn",
        on_click=_activate_demo,
    )

    uploaded_file = st.file_uploader(
        "Upload application logs",
        type=["log", "txt", "csv", "json"],
        key=f"log_uploader_{st.session_state.uploader_nonce}",
        on_change=_on_file_upload,
        help="Supports LOG, TXT, CSV, or JSON/NDJSON formats. Uploaded files take priority over demo/sample data.",
    )

    sample_choice = st.selectbox(
        "Or test bundled sample format:",
        ["None", "prod_outage_sample.log", "prod_outage_sample.json", "prod_outage_sample.csv"],
        index=0,
        key=f"sample_select_{st.session_state.sample_nonce}",
        on_change=_on_sample_change,
    )

    st.markdown("---")
    st.markdown("### 2. Privacy & Sanitization")
    mask_ips = st.toggle(
        "Mask IPv4 addresses",
        value=False,
        help="Passwords, API keys, Bearer/JWT tokens, DB credentials, emails, SSNs, and card numbers are ALWAYS redacted.",
    )

    st.markdown("---")
    st.markdown("### 3. AI Root Cause Engine")
    env_key = _get_configured_gemini_key()
    use_gemini = st.toggle(
        "Enhance RCA with Gemini API",
        value=bool(env_key),
        help="Optional. Core parsing, grouping, spike detection & heuristic RCA run 100% locally without an API key.",
    )
    gemini_key_input = ""
    if use_gemini:
        gemini_key_input = st.text_input(
            "Gemini API Key",
            value=env_key,
            type="password",
            placeholder="AIza...",
            help="Stored only in session memory. Only sanitized/redacted summaries are sent.",
        )

# Uploaded files always take priority over demo or sample data
if uploaded_file is not None:
    raw_bytes = uploaded_file.getvalue()
    file_sig = (
        getattr(uploaded_file, "file_id", None),
        uploaded_file.name,
        len(raw_bytes),
        hashlib.sha256(raw_bytes).hexdigest(),
    )
    if st.session_state.active_mode != "upload" or st.session_state.uploaded_sig != file_sig:
        st.session_state.active_mode = "upload"
        st.session_state.uploaded_sig = file_sig
        st.session_state.source_name = uploaded_file.name
        st.session_state.raw_content = raw_bytes
        _bump_dataset_version()
elif st.session_state.active_mode == "upload":
    # User cleared the uploaded file
    st.session_state.active_mode = None
    st.session_state.uploaded_sig = None
    st.session_state.source_name = None
    st.session_state.raw_content = None
    _bump_dataset_version()

# ---------------- Header ----------------
active_source = st.session_state.source_name or "Awaiting Log Telemetry"
ai_mode_label = "Gemini AI + Heuristic" if (use_gemini and gemini_key_input.strip()) else "Deterministic Offline Engine"

st.markdown(
    f"""
    <div class="iq-header">
        <div>
            <div class="iq-brand-title">IncidentIQ — Intelligent Incident & RCA Platform</div>
            <div class="iq-brand-sub">Automated log sanitization, error clustering, anomaly spike detection, and hypothesis-driven root cause analysis</div>
        </div>
        <div class="iq-pill-row">
            <span class="iq-pill iq-pill-cyan">Source: {html.escape(active_source)}</span>
            <span class="iq-pill iq-pill-green">PII Redaction: Active</span>
            <span class="iq-pill">{html.escape(ai_mode_label)}</span>
        </div>
    </div>
    """,
    unsafe_allow_html=True,
)

# ---------------- Landing Screen if no dataset loaded ----------------
if st.session_state.raw_content is None:
    col_hero, col_info = st.columns([1.4, 1], gap="large")
    with col_hero:
        st.markdown(
            """
            <div class="iq-card">
                <h3 style="margin-top:0; color:#F8FAFC;">Start Incident Triage in Seconds</h3>
                <p style="color:#CBD5E1; line-height:1.6;">
                    Upload production logs in <strong>LOG, TXT, CSV, or JSON</strong> format from the left sidebar, or launch our
                    built-in realistic multi-service production outage scenario with one click.
                </p>
                <ul style="color:#94A3B8; line-height:1.8;">
                    <li><strong>Automatic Sanitization:</strong> Redacts passwords, JWTs, Bearer tokens, DB DSNs, API keys, emails &amp; cards before display or AI calls.</li>
                    <li><strong>Error Clustering &amp; Severity Scoring:</strong> Normalizes dynamic IDs into canonical incident signatures ranked by blast radius &amp; impact.</li>
                    <li><strong>Statistical Spike Detection:</strong> Modified Z-Score (MAD) + rolling baseline flags anomalous error bursts.</li>
                    <li><strong>Zero-Key Operation:</strong> Full detection &amp; playbook RCA work offline; optional Gemini API enriches hypotheses.</li>
                </ul>
            </div>
            """,
            unsafe_allow_html=True,
        )
        st.button(
            "⚡ Load One-Click Production Demo Now",
            type="primary",
            width="stretch",
            key="hero_demo_btn",
            on_click=_activate_demo,
        )

    with col_info:
        st.markdown(
            """
            <div class="iq-card">
                <h4 style="margin-top:0; color:#7DD3FC;">Included Demo Outage Scenario</h4>
                <p style="color:#94A3B8; font-size:0.9rem;">
                    ~240 realistic microservice events spanning 90 minutes across 8 services with 4 correlated failure bursts:
                </p>
                <div style="font-size:0.86rem; color:#CBD5E1; line-height:1.7;">
                    • <strong>Database:</strong> Hikari connection pool exhaustion, superuser slot saturation &amp; row deadlocks<br>
                    • <strong>API &amp; Gateway:</strong> 504 upstream timeouts, circuit-breaker trips &amp; 429 rate limits<br>
                    • <strong>Authentication:</strong> JWT signature verification failures &amp; edge 401 credential bursts<br>
                    • <strong>Memory &amp; Compute:</strong> JVM GC stalls &amp; Kubernetes <code>OOMKilled</code> exits
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    st.stop()

# ---------------- Run Analysis Pipeline ----------------
parse_res, detection, rcas, exec_summary = _run_pipeline(
    st.session_state.raw_content,
    st.session_state.source_name,
    mask_ips=mask_ips,
    gemini_key=gemini_key_input.strip(),
    use_gemini=use_gemini,
)

for w in parse_res.warnings:
    st.warning(w)

if parse_res.df.empty:
    st.error("No log entries could be parsed from the provided file. Please check the format and try again.")
    st.stop()

kpis = detection.kpis
ds_ver = st.session_state.dataset_version

# ---------------- Main Dashboard Tabs ----------------
tab_overview, tab_incidents, tab_anomalies, tab_logs, tab_export = st.tabs(
    [
        "📊 Operations Overview",
        "🚨 Incidents & RCA",
        "📈 Spikes & Service Map",
        "🔎 Filterable Log Explorer",
        "📄 Export & Postmortem",
    ]
)

# ================= TAB 1: OVERVIEW =================
with tab_overview:
    k1, k2, k3, k4, k5, k6 = st.columns(6)
    with k1:
        st.markdown(_render_kpi_card("Total Log Events", f"{kpis['total_events']:,}", f"Format: {parse_res.source_format}"), unsafe_allow_html=True)
    with k2:
        err_accent = "#EF4444" if kpis["error_rate_pct"] >= 15 else ("#F59E0B" if kpis["error_rate_pct"] >= 5 else "#10B981")
        st.markdown(_render_kpi_card("Error & Critical Rate", f"{kpis['error_rate_pct']}%", f"{kpis['error_events']:,} error events", err_accent), unsafe_allow_html=True)
    with k3:
        st.markdown(_render_kpi_card("Active Incidents", str(kpis["active_incidents"]), f"{kpis['critical_high_incidents']} Critical / High", "#38BDF8"), unsafe_allow_html=True)
    with k4:
        spike_accent = "#EF4444" if kpis["anomaly_spikes"] > 0 else "#10B981"
        st.markdown(_render_kpi_card("Anomaly Spikes", str(kpis["anomaly_spikes"]), f"Bucket: {detection.bucket_label}", spike_accent), unsafe_allow_html=True)
    with k5:
        st.markdown(_render_kpi_card("Affected Services", str(kpis["affected_services"]), f"Of {len(detection.service_health_df)} total services"), unsafe_allow_html=True)
    with k6:
        st.markdown(_render_kpi_card("Secrets Redacted", f"{kpis['redactions_total']:,}", "Sanitized before display/AI", "#10B981"), unsafe_allow_html=True)

    st.markdown("<div style='height:0.75rem;'></div>", unsafe_allow_html=True)

    # Executive Summary + Privacy Breakdown
    col_exec, col_priv = st.columns([2.2, 1], gap="medium")
    with col_exec:
        actions_html = "".join(f"<li>{html.escape(a)}</li>" for a in exec_summary.get("priority_actions", []))
        st.markdown(
            f"""
            <div class="iq-card">
                <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:0.45rem;">
                    <span style="font-weight:700; font-size:1.02rem; color:#F8FAFC;">Executive Operational Summary</span>
                    <span class="iq-pill iq-pill-cyan">{html.escape(str(exec_summary.get('mode', '')))}</span>
                </div>
                <div style="font-weight:600; color:#7DD3FC; margin-bottom:0.45rem;">{html.escape(str(exec_summary.get('headline', '')))}</div>
                <p style="color:#CBD5E1; font-size:0.9rem; line-height:1.55; margin-bottom:0.6rem;">{html.escape(str(exec_summary.get('narrative', '')))}</p>
                <div style="font-size:0.82rem; font-weight:700; color:#94A3B8; text-transform:uppercase; letter-spacing:0.04em;">Immediate Triage Priorities</div>
                <ul style="color:#E2E8F0; font-size:0.86rem; margin-top:0.35rem; margin-bottom:0;">{actions_html}</ul>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with col_priv:
        red_counts = parse_res.redaction_report.counts
        if red_counts:
            red_items = "".join(
                f"<div style='display:flex; justify-content:space-between; padding:0.2rem 0; border-bottom:1px solid rgba(148,163,184,0.1);'>"
                f"<span style='color:#CBD5E1;'>{html.escape(cat.replace('_', ' ').title())}</span>"
                f"<span style='color:#6EE7B7; font-weight:700;'>{cnt}</span></div>"
                for cat, cnt in sorted(red_counts.items(), key=lambda x: -x[1])
            )
        else:
            red_items = "<div style='color:#94A3B8;'>No sensitive patterns detected in uploaded logs.</div>"
        st.markdown(
            f"""
            <div class="iq-card">
                <div style="font-weight:700; font-size:0.98rem; color:#F8FAFC; margin-bottom:0.5rem;">🔒 Data Sanitization Audit</div>
                <div style="font-size:0.82rem; color:#94A3B8; margin-bottom:0.6rem;">
                    Automatic redaction applied before UI rendering, report export, or AI calls.
                </div>
                <div style="font-size:0.84rem;">{red_items}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    # Primary Time-Series Chart: Error Volume + Baseline + Anomaly Spikes
    ts_df = detection.timeseries_df
    fig_ts = go.Figure()
    fig_ts.add_trace(
        go.Bar(
            x=ts_df["bucket"],
            y=ts_df["error_events"],
            name="Error & Critical Events",
            marker_color="rgba(56, 189, 248, 0.68)",
            hovertemplate="<b>%{x}</b><br>Errors: %{y}<extra></extra>",
        )
    )
    fig_ts.add_trace(
        go.Scatter(
            x=ts_df["bucket"],
            y=ts_df["baseline"],
            name="Rolling Median Baseline",
            mode="lines",
            line=dict(color="#94A3B8", width=2, dash="dot"),
        )
    )
    spike_pts = ts_df[ts_df["is_spike"]]
    if not spike_pts.empty:
        fig_ts.add_trace(
            go.Scatter(
                x=spike_pts["bucket"],
                y=spike_pts["error_events"],
                name="Detected Anomaly Spike",
                mode="markers+text",
                marker=dict(color="#EF4444", size=13, symbol="diamond", line=dict(color="#FEE2E2", width=1.5)),
                text=[f"Z={z:.1f}" for z in spike_pts["z_score"]],
                textposition="top center",
                textfont=dict(color="#FCA5A5", size=11),
                hovertemplate="<b>ANOMALY SPIKE</b><br>%{x}<br>Errors: %{y}<br>%{customdata}<extra></extra>",
                customdata=spike_pts["spike_reason"],
            )
        )
    st.plotly_chart(_plotly_dark_layout(fig_ts, height=340, title=f"Error Rate & Anomaly Spike Detection ({detection.bucket_label} buckets)"), width="stretch", key=f"fig_ts_{ds_ver}")

    c_left, c_right = st.columns(2, gap="medium")
    with c_left:
        if detection.incidents:
            inc_df = pd.DataFrame(
                [
                    {
                        "Severity": inc.severity,
                        "Category": inc.category,
                        "Count": inc.count,
                        "Incident": inc.incident_id,
                    }
                    for inc in detection.incidents
                ]
            )
            fig_sev = px.bar(
                inc_df,
                x="Category",
                y="Count",
                color="Severity",
                color_discrete_map=SEVERITY_COLORS,
                hover_data=["Incident"],
            )
            st.plotly_chart(_plotly_dark_layout(fig_sev, height=310, title="Incident Error Volume by Domain & Severity"), width="stretch", key=f"fig_sev_{ds_ver}")
        else:
            st.info("No recurring error incidents detected.")

    with c_right:
        svc_df = detection.service_health_df
        if not svc_df.empty:
            fig_svc = px.bar(
                svc_df,
                x="error_events",
                y="service",
                orientation="h",
                color="health_status",
                color_discrete_map={"Critical": "#EF4444", "Degraded": "#F59E0B", "Healthy": "#10B981"},
                hover_data=["total_events", "error_rate_pct", "incident_count"],
            )
            fig_svc.update_layout(yaxis=dict(categoryorder="total ascending"))
            st.plotly_chart(_plotly_dark_layout(fig_svc, height=310, title="Errors & Health Status by Service"), width="stretch", key=f"fig_svc_{ds_ver}")


# ================= TAB 2: INCIDENTS & RCA =================
with tab_incidents:
    if not detection.incidents:
        st.success("No recurring error incidents detected in this log dataset.")
    else:
        inc_summary_rows = [
            {
                "ID": inc.incident_id,
                "Severity": inc.severity,
                "Score": inc.severity_score,
                "Category": inc.category,
                "Title": inc.title,
                "Events": inc.count,
                "Services": ", ".join(inc.affected_services),
                "Spike": "Yes" if inc.has_anomaly_spike else "No",
                "First Seen": str(inc.first_seen),
            }
            for inc in detection.incidents
        ]
        st.dataframe(pd.DataFrame(inc_summary_rows), width="stretch", hide_index=True)

        selected_id = st.selectbox(
            "Select Incident for Deep-Dive Root Cause Analysis",
            [inc.incident_id for inc in detection.incidents],
            key=f"inc_select_{ds_ver}",
            format_func=lambda iid: next(
                f"{i.incident_id} — [{i.severity}] {i.title} ({i.count} events)"
                for i in detection.incidents
                if i.incident_id == iid
            ),
        )
        inc: Incident = next(i for i in detection.incidents if i.incident_id == selected_id)
        rca: IncidentRCA = rcas[inc.incident_id]

        # Incident Header Card
        svcs_html = " ".join(f'<span class="iq-pill iq-pill-cyan">{html.escape(s)}</span>' for s in inc.affected_services)
        st.markdown(
            f"""
            <div class="iq-card">
                <div style="display:flex; justify-content:space-between; align-items:flex-start; flex-wrap:wrap; gap:0.75rem;">
                    <div>
                        <span class="iq-badge iq-sev-{inc.severity}">{inc.severity} • Score {inc.severity_score}/100</span>
                        <span class="iq-pill" style="margin-left:0.4rem;">{html.escape(inc.category)}</span>
                        <h3 style="margin:0.5rem 0 0.25rem 0; color:#F8FAFC;">{html.escape(inc.incident_id)}: {html.escape(inc.title)}</h3>
                        <div style="color:#94A3B8; font-size:0.84rem;">
                            Window: {inc.first_seen} → {inc.last_seen} ({inc.duration_minutes} min) •
                            Occurrences: <strong>{inc.count}</strong> (Critical: {inc.critical_count}, Error: {inc.error_count})
                        </div>
                    </div>
                    <div class="iq-pill-row">{svcs_html}</div>
                </div>
                <div style="margin-top:0.75rem; font-size:0.82rem; color:#94A3B8;">
                    <strong>Normalized Signature:</strong> <code>{html.escape(inc.signature)}</code>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        col_rca, col_meta = st.columns([1.45, 1], gap="medium")
        with col_rca:
            st.markdown(
                f'<div class="iq-disclaimer">⚠️ <strong>{html.escape(rca.mode)}:</strong> {html.escape(rca.disclaimer)}</div>',
                unsafe_allow_html=True,
            )
            st.markdown(f"**Operational Summary:** {rca.summary}")

            st.markdown("#### Possible Root Causes *(Hypotheses)*")
            for idx, h in enumerate(rca.hypotheses, start=1):
                st.markdown(
                    f"""
                    <div class="iq-hyp-box">
                        <div style="display:flex; justify-content:space-between; margin-bottom:0.25rem;">
                            <strong style="color:#7DD3FC;">Hypothesis {idx}</strong>
                            <span class="iq-pill">Confidence: {html.escape(h['confidence'])}</span>
                        </div>
                        <div style="color:#F1F5F9; font-size:0.92rem; margin-bottom:0.25rem;">{html.escape(h['hypothesis'])}</div>
                        <div style="color:#94A3B8; font-size:0.82rem;"><em>Evidence:</em> {html.escape(h['evidence'])}</div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

            st.markdown("#### Recommended Resolution Steps")
            for step_idx, step in enumerate(rca.resolutions, start=1):
                st.markdown(f"{step_idx}. {step}")

            st.markdown("#### Preventive Safeguards")
            for prev in rca.preventive_actions:
                st.markdown(f"- {prev}")

        with col_meta:
            st.markdown("#### Severity Classification Rationale")
            for r in inc.severity_rationale:
                st.markdown(f"- {r}")

            # Mini incident occurrence chart
            inc_events = detection.df.loc[inc.event_indices].copy()
            if not inc_events.empty:
                inc_events["bucket"] = inc_events["timestamp"].dt.floor("5min")
                inc_ts = inc_events.groupby("bucket").size().reset_index(name="events")
                fig_inc = px.bar(inc_ts, x="bucket", y="events", color_discrete_sequence=[SEVERITY_COLORS[inc.severity]])
                st.plotly_chart(_plotly_dark_layout(fig_inc, height=220, title=f"{inc.incident_id} Occurrence Burst"), width="stretch", key=f"fig_inc_{ds_ver}_{inc.incident_id}")

            st.markdown("#### Sanitized Sample Logs")
            samples_block = "\n".join(inc.sample_messages[:4])
            st.markdown(f'<div class="iq-terminal">{html.escape(samples_block)}</div>', unsafe_allow_html=True)


# ================= TAB 3: ANOMALIES & SERVICE MAP =================
with tab_anomalies:
    if detection.incidents:
        # Incident Timeline Gantt
        timeline_rows = []
        for inc in detection.incidents:
            end_ts = inc.last_seen if inc.last_seen > inc.first_seen else inc.first_seen + pd.Timedelta(minutes=1)
            timeline_rows.append(
                {
                    "Incident": f"{inc.incident_id}: {inc.title[:42]}",
                    "Start": inc.first_seen,
                    "End": end_ts,
                    "Severity": inc.severity,
                    "Services": ", ".join(inc.affected_services),
                    "Count": inc.count,
                }
            )
        tl_df = pd.DataFrame(timeline_rows)
        fig_tl = px.timeline(
            tl_df,
            x_start="Start",
            x_end="End",
            y="Incident",
            color="Severity",
            color_discrete_map=SEVERITY_COLORS,
            hover_data=["Services", "Count"],
        )
        fig_tl.update_yaxes(autorange="reversed")
        st.plotly_chart(_plotly_dark_layout(fig_tl, height=340, title="Incident Lifespan & Overlap Timeline"), width="stretch", key=f"fig_tl_{ds_ver}")

    col_sp, col_sv = st.columns(2, gap="medium")
    with col_sp:
        st.markdown("#### Statistical Error Spike Windows")
        if not detection.spikes:
            st.info("No anomalous error-rate spikes exceeded the Modified Z-Score threshold.")
        else:
            spike_df = pd.DataFrame(
                [
                    {
                        "Timestamp": str(sp.timestamp),
                        "Errors": sp.error_count,
                        "Baseline": sp.baseline,
                        "Modified Z": sp.z_score,
                        "Top Service": sp.top_service,
                        "Top Incident": sp.top_incident_id,
                    }
                    for sp in detection.spikes
                ]
            )
            st.dataframe(spike_df, width="stretch", hide_index=True)

    with col_sv:
        st.markdown("#### Service Health Matrix")
        st.dataframe(detection.service_health_df, width="stretch", hide_index=True)


# ================= TAB 4: LOG EXPLORER =================
with tab_logs:
    log_df = detection.df.copy()
    f1, f2, f3, f4 = st.columns([1, 1, 1, 1.5])
    with f1:
        sel_levels = st.multiselect("Log Level", ["CRITICAL", "ERROR", "WARN", "INFO", "DEBUG"], default=["CRITICAL", "ERROR", "WARN", "INFO"], key=f"filter_lvl_{ds_ver}")
    with f2:
        all_svcs = sorted(log_df["service"].unique().tolist())
        sel_svcs = st.multiselect("Service", all_svcs, default=all_svcs, key=f"filter_svc_{ds_ver}")
    with f3:
        inc_opts = ["All"] + [i.incident_id for i in detection.incidents]
        sel_inc = st.selectbox("Incident ID", inc_opts, key=f"filter_inc_{ds_ver}")
    with f4:
        search_q = st.text_input("Search sanitized message", placeholder="e.g. deadlock, OOMKilled, 504...", key=f"filter_q_{ds_ver}")

    filtered = log_df[log_df["level"].isin(sel_levels) & log_df["service"].isin(sel_svcs)]
    if sel_inc != "All":
        filtered = filtered[filtered["incident_id"] == sel_inc]
    if search_q.strip():
        filtered = filtered[filtered["message"].str.contains(search_q.strip(), case=False, na=False)]

    st.caption(f"Showing {len(filtered):,} of {len(log_df):,} sanitized log events")
    display_cols = ["timestamp", "level", "service", "incident_id", "message", "redactions"]
    st.dataframe(filtered[display_cols], width="stretch", hide_index=True, height=460)


# ================= TAB 5: EXPORT & REPORT =================
with tab_export:
    st.markdown("#### Export Sanitized Incident Analysis & Postmortem")
    st.caption("All exports exclude raw unredacted credentials, tokens, and PII.")

    md_report = build_markdown_report(detection, rcas, exec_summary)
    json_report = build_json_report(detection, rcas, exec_summary)
    inc_csv = build_incidents_csv(detection)
    logs_csv = detection.df[["event_id", "timestamp", "level", "service", "incident_id", "message", "redactions"]].to_csv(index=False)

    d1, d2, d3, d4 = st.columns(4)
    with d1:
        st.download_button(
            "⬇️ Markdown Postmortem (.md)",
            data=md_report,
            file_name="IncidentIQ_Postmortem_Report.md",
            mime="text/markdown",
            width="stretch",
        )
    with d2:
        st.download_button(
            "⬇️ Full Analysis Bundle (.json)",
            data=json_report,
            file_name="IncidentIQ_Analysis_Bundle.json",
            mime="application/json",
            width="stretch",
        )
    with d3:
        st.download_button(
            "⬇️ Incidents Summary (.csv)",
            data=inc_csv,
            file_name="IncidentIQ_Incidents_Summary.csv",
            mime="text/csv",
            width="stretch",
        )
    with d4:
        st.download_button(
            "⬇️ Sanitized Logs (.csv)",
            data=logs_csv,
            file_name="IncidentIQ_Sanitized_Logs.csv",
            mime="text/csv",
            width="stretch",
        )

    with st.expander("Preview Markdown Postmortem Report", expanded=True):
        st.markdown(md_report)
