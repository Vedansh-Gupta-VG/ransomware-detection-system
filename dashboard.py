"""
dashboard.py  (production EDR-grade)
==========================================
RansomShield Real-Time Security Dashboard.

Panels:
  Row 1  - 6 KPI metric cards
  Row 2  - Entropy timeline (with threshold + slope annotation) + Threat gauge
  Row 3  - Disk I/O dual-line + CPU timeline + rename/ext-change counters
  Row 4  - Active alerts table (color-coded) + Feature importance bar
  Row 5  - Correlation indicators (joint signal flags)
  Row 6  - Incident panel (grouped HIGH/CRITICAL alert clusters)
  Row 7  - Forensics log (filterable, exportable)
  Row 8  - ML performance metrics

Data sources:
  data/sample_logs/monitor.log  - CSV event stream
  alerts.log                    - legacy CSV (backward compat)
  data/sample_logs/alerts.json  - JSON structured alerts
  data/sample_logs/siem_incidents.json - incident clusters
  ml/results.json               - trained model metrics
"""

import os
import json
import datetime
import pandas as pd
import numpy as np
import streamlit as st

try:
    import plotly.graph_objects as go
    PLOTLY_OK = True
except ImportError:
    PLOTLY_OK = False

try:
    from streamlit_autorefresh import st_autorefresh
    AUTOREFRESH_OK = True
except ImportError:
    AUTOREFRESH_OK = False

# ── Paths ─────────────────────────────────────────────────────────────────────
LOG_CSV       = "data/sample_logs/monitor.log"
ALERTS_LOG    = "alerts.log"
JSON_ALERTS   = "data/sample_logs/alerts.json"
INCIDENTS_LOG = "data/sample_logs/siem_incidents.json"
RESULTS_JSON  = "ml/results.json"
REFRESH_MS    = 3000

SEVERITY_COLORS = {
    "CRITICAL": "#dc2626",
    "HIGH":     "#ea580c",
    "MEDIUM":   "#d97706",
    "LOW":      "#16a34a",
}

# ── Page setup ────────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="RansomShield EDR",
    page_icon="",
    layout="wide",
    initial_sidebar_state="expanded",
)

if AUTOREFRESH_OK:
    st_autorefresh(interval=REFRESH_MS, key="autorefresh")

st.markdown("""
<style>
.rs-header {
    font-size:1.7rem; font-weight:700; letter-spacing:-0.5px;
    color: inherit; border-bottom:3px solid #1e40af;
    padding-bottom:0.4rem; margin-bottom:1rem;
}
.rs-section { font-size:1rem; font-weight:600; color:#60a5fa;
              margin:0.8rem 0 0.3rem; }
.kpi-val    { font-size:2rem; font-weight:700; }
.kpi-lbl    { font-size:0.75rem; color:#64748b; text-transform:uppercase;
              letter-spacing:0.05em; }
.corr-flag  { display:inline-block; padding:3px 10px; border-radius:999px;
              font-size:0.78rem; font-weight:600; margin:3px; }
.corr-on    { background:#fef2f2; color:#dc2626; border:1px solid #fca5a5; }
.corr-off   { background:#f0fdf4; color:#16a34a; border:1px solid #86efac; }
.inc-card   { background:#fafafa; border:1px solid #e2e8f0; border-radius:8px;
              padding:10px 14px; margin-bottom:8px; }
</style>
""", unsafe_allow_html=True)


# ── Loaders ────────────────────────────────────────────────────────────────────

@st.cache_data(ttl=2)
def load_csv_log(path: str, tail: int = 300) -> pd.DataFrame:
    if not os.path.exists(path):
        return pd.DataFrame()
    try:
        df = pd.read_csv(
            path,
            names=["timestamp","process_name","pid","file",
                   "entropy_bits","entropy_norm","entropy_slope",
                   "io_read_mb","io_write_mb","rw_ratio",
                   "cpu_percent","file_mod_count_3s","files_high_entropy",
                   "risk_score","severity","alert",
                   "rename_events","ext_changes","joint_entropy_io"],
            on_bad_lines="skip",
        )
        df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
        for col in ["entropy_bits","entropy_norm","entropy_slope",
                    "io_read_mb","io_write_mb","rw_ratio",
                    "cpu_percent","risk_score"]:
            df[col] = pd.to_numeric(df[col], errors="coerce")
        return df.tail(tail)
    except Exception:
        return pd.DataFrame()


@st.cache_data(ttl=2)
def load_alerts_log(path: str) -> pd.DataFrame:
    if not os.path.exists(path):
        return pd.DataFrame()
    try:
        df = pd.read_csv(path, names=["timestamp","file","entropy","alert"],
                         on_bad_lines="skip")
        df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
        return df
    except Exception:
        return pd.DataFrame()


@st.cache_data(ttl=2)
def load_json_alerts(path: str, limit: int = 50) -> list[dict]:
    if not os.path.exists(path):
        return []
    alerts = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    alerts.append(json.loads(line))
                except Exception:
                    pass
    return alerts[-limit:]


@st.cache_data(ttl=5)
def load_incidents(path: str) -> list[dict]:
    if not os.path.exists(path):
        return []
    try:
        with open(path) as f:
            return json.load(f)
    except Exception:
        return []


@st.cache_data(ttl=60)
def load_ml_results() -> dict:
    if os.path.exists(RESULTS_JSON):
        with open(RESULTS_JSON) as f:
            return json.load(f)
    return {}


# ── Sidebar ────────────────────────────────────────────────────────────────────
with st.sidebar:
    st.markdown("###  RansomShield EDR")
    st.markdown("---")

    monitor_on  = os.path.exists(LOG_CSV)
    model_on    = os.path.exists("ml/model.pkl")
    st.markdown(f"**Monitor** {' Active' if monitor_on else ' Offline'}")
    st.markdown(f"**ML Model** {' Loaded' if model_on else '⚠️ Not trained'}")

    st.markdown("---")
    st.markdown("**Quick Actions**")
    if st.button(" Phase 2 (encrypt)"):
        import subprocess
        subprocess.Popen(["python", "simulator/advanced_attack.py", "--phase", "2"])
        st.success("Simulation started!")

    if st.button("🔄 Reset All Data"):
        for f in [ALERTS_LOG, JSON_ALERTS, INCIDENTS_LOG, LOG_CSV]:
            if os.path.exists(f):
                open(f, "w").close()
        st.cache_data.clear()
        st.success("Cleared all logs and graphs. Waiting for new events...")

    st.markdown("---")
    st.markdown("**Filters**")
    show_alerts_only = st.checkbox("Alert events only")
    sev_filter = st.multiselect(
        "Severity", ["CRITICAL","HIGH","MEDIUM","LOW"],
        default=["CRITICAL","HIGH","MEDIUM","LOW"],
    )
    log_tail = st.slider("Log rows shown", 20, 300, 100)

    st.markdown("---")
    st.caption(f"Refresh: {REFRESH_MS//1000}s  |  {datetime.datetime.now().strftime('%H:%M:%S')}")
    st.caption("RansomShield")


# ── Load data ──────────────────────────────────────────────────────────────────
df       = load_csv_log(LOG_CSV)
df_al    = load_alerts_log(ALERTS_LOG)
j_alerts = load_json_alerts(JSON_ALERTS)
incidents= load_incidents(INCIDENTS_LOG)
ml_res   = load_ml_results()

alert_count     = int((df_al["alert"] == "RANSOMWARE_ALERT").sum()) if not df_al.empty else 0
last_score      = float(pd.to_numeric(df["risk_score"], errors="coerce").fillna(0).iloc[-1]) if not df.empty and "risk_score" in df.columns else 0.0
last_entropy = float(pd.to_numeric(df["entropy_bits"], errors="coerce").fillna(0).iloc[-1]) if not df.empty else 0
last_write = float(pd.to_numeric(df["io_write_mb"], errors="coerce").fillna(0).iloc[-1]) if not df.empty else 0
last_cpu = float(pd.to_numeric(df["cpu_percent"], errors="coerce").fillna(0).iloc[-1]) if not df.empty else 0
last_renames = int(pd.to_numeric(df["rename_events"], errors="coerce").fillna(0).iloc[-1]) if not df.empty and "rename_events" in df.columns else 0
last_ext = int(pd.to_numeric(df["ext_changes"], errors="coerce").fillna(0).iloc[-1]) if not df.empty and "ext_changes" in df.columns else 0
last_joint_io   = bool(df["joint_entropy_io"].iloc[-1]) if not df.empty and "joint_entropy_io" in df.columns else False
last_severity   = df["severity"].iloc[-1] if not df.empty and "severity" in df.columns else "LOW"


# ═══════════════════════════════════════════════════════════════════════════════
# Header
# ═══════════════════════════════════════════════════════════════════════════════
st.markdown('<div class="rs-header"> RansomShield - Dynamic Execution Fingerprinting Dashboard</div>',
            unsafe_allow_html=True)


# ═══════════════════════════════════════════════════════════════════════════════
# Row 1: KPI cards
# ═══════════════════════════════════════════════════════════════════════════════
c1,c2,c3,c4,c5,c6 = st.columns(6)
sc = SEVERITY_COLORS.get(last_severity, "#4ade80")

def kpi(col, label, value, color="inherit"):
    with col:
        st.markdown(
            f'<div class="kpi-val" style="color:{color}">{value}</div>'
            f'<div class="kpi-lbl">{label}</div>',
            unsafe_allow_html=True,
        )

kpi(c1, "Risk Score",    f"{last_score:.3f}",       sc)
kpi(c2, "Entropy (bits)",f"{last_entropy:.3f}",     "#60a5fa")
kpi(c3, "Alerts Fired",  str(alert_count),           "#dc2626" if alert_count else "#16a34a")
kpi(c4, "Write MB/s",    f"{last_write:.2f}",        "#ea580c")
kpi(c5, "Renames",       str(last_renames),          "#ef4444" if last_renames > 2 else "inherit")
kpi(c6, "Ext Changes",   str(last_ext),              "#ef4444" if last_ext > 0 else "inherit")
st.divider()


# ═══════════════════════════════════════════════════════════════════════════════
# Row 2: Entropy timeline + Threat gauge
# ═══════════════════════════════════════════════════════════════════════════════
col_ent, col_gauge = st.columns([2, 1])

with col_ent:
    st.markdown('<div class="rs-section"> Entropy Evolution Timeline</div>', unsafe_allow_html=True)
    if not df.empty and "entropy_bits" in df.columns and PLOTLY_OK:
        fig = go.Figure()
        fig.add_trace(go.Scatter(
            x=df["timestamp"], y=df["entropy_bits"],
            mode="lines+markers", name="Entropy (bits)",
            line=dict(color="#1d4ed8", width=2),
            marker=dict(size=3),
        ))
        # Slope annotation (rising entropy = encryption in progress)
        if "entropy_slope" in df.columns and len(df) > 5:
            slope_vals = df["entropy_slope"].tail(20)
            slope_mean = slope_vals.mean()
            slope_color = "#dc2626" if slope_mean > 0.01 else "#16a34a"
            fig.add_annotation(
                x=df["timestamp"].iloc[-1], y=df["entropy_bits"].iloc[-1],
                text=f"slope: {slope_mean:+.4f}",
                showarrow=True, arrowhead=2, font=dict(color=slope_color, size=11),
            )
        fig.add_hline(y=7.0, line_dash="dash", line_color="#dc2626",
                      annotation_text="Threshold 7.0 bits", annotation_position="top right")
        fig.add_hrect(y0=7.0, y1=8.0, fillcolor="rgba(220,38,38,0.05)", line_width=0)
        fig.update_layout(height=300, margin=dict(l=20,r=20,t=20,b=20),
                          xaxis_title="Time", yaxis_title="Shannon Entropy (bits)",
                          yaxis=dict(range=[0,8.3]),
                          plot_bgcolor="rgba(0,0,0,0)", paper_bgcolor="rgba(0,0,0,0)", showlegend=False)
        fig.update_xaxes(showgrid=True, gridcolor="#334155")
        fig.update_yaxes(showgrid=True, gridcolor="#334155")
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.info("No entropy data. Run `python detector/monitor.py`")

with col_gauge:
    st.markdown('<div class="rs-section"> Risk Score Gauge</div>', unsafe_allow_html=True)
    if PLOTLY_OK:
        gauge_val = last_score * 100
        g_color   = sc
        fig_g = go.Figure(go.Indicator(
            mode="gauge+number+delta",
            value=round(gauge_val, 1),
            delta={"reference": 30},
            number={"suffix": "%", "font": {"size": 30, "color": g_color}},
            gauge={
                "axis":  {"range": [0, 100], "tickwidth": 1},
                "bar":   {"color": g_color, "thickness": 0.25},
                "steps": [
                    {"range": [0, 30],  "color": "#dcfce7"},
                    {"range": [30, 55], "color": "#fef9c3"},
                    {"range": [55, 80], "color": "#ffedd5"},
                    {"range": [80,100], "color": "#fee2e2"},
                ],
                "threshold": {"line": {"color": "#1e293b","width":3}, "value": 80},
            },
        ))
        fig_g.update_layout(height=280, margin=dict(l=10,r=10,t=30,b=10))
        st.plotly_chart(fig_g, use_container_width=True)
        emoji = {"CRITICAL":"","HIGH":"","MEDIUM":"","LOW":""}
        st.markdown(
            f'<div style="text-align:center;font-size:1.2rem;font-weight:700;color:{sc}">'
            f'{emoji.get(last_severity,"")} {last_severity}</div>',
            unsafe_allow_html=True,
        )


# ═══════════════════════════════════════════════════════════════════════════════
# Row 3: I/O + CPU
# ═══════════════════════════════════════════════════════════════════════════════
c_io, c_cpu = st.columns(2)

with c_io:
    st.markdown('<div class="rs-section"> Disk I/O Rate (MB/s)</div>', unsafe_allow_html=True)
    if not df.empty and "io_write_mb" in df.columns and PLOTLY_OK:
        fig_io = go.Figure()
        fig_io.add_trace(go.Scatter(
            x=df["timestamp"], y=df["io_write_mb"],
            mode="lines", name="Write", fill="tozeroy",
            line=dict(color="#dc2626", width=2),
            fillcolor="rgba(220,38,38,0.1)",
        ))
        fig_io.add_trace(go.Scatter(
            x=df["timestamp"], y=df["io_read_mb"],
            mode="lines", name="Read",
            line=dict(color="#2563eb", width=1.5, dash="dot"),
        ))
        fig_io.add_hline(y=30, line_dash="dot", line_color="#ea580c",
                         annotation_text="Burst threshold 30MB/s")
        fig_io.update_layout(height=220, margin=dict(l=20,r=20,t=10,b=20),
                             plot_bgcolor="rgba(0,0,0,0)", paper_bgcolor="rgba(0,0,0,0)",
                             legend=dict(orientation="h", x=0, y=1.1))
        fig_io.update_xaxes(showgrid=True, gridcolor="#334155")
        fig_io.update_yaxes(showgrid=True, gridcolor="#334155")
        st.plotly_chart(fig_io, use_container_width=True)
    else:
        st.info("No I/O data yet.")

with c_cpu:
    st.markdown('<div class="rs-section"> CPU Usage %</div>', unsafe_allow_html=True)
    if not df.empty and "cpu_percent" in df.columns and PLOTLY_OK:
        fig_cpu = go.Figure()
        fig_cpu.add_trace(go.Scatter(
            x=df["timestamp"], y=df["cpu_percent"],
            mode="lines", name="CPU %", fill="tozeroy",
            line=dict(color="#7c3aed", width=2),
            fillcolor="rgba(124,58,237,0.1)",
        ))
        fig_cpu.add_hline(y=40, line_dash="dash", line_color="#ea580c",
                          annotation_text="Spike threshold 40%")
        fig_cpu.update_layout(height=220, margin=dict(l=20,r=20,t=10,b=20),
                              yaxis=dict(range=[0,105]),
                              plot_bgcolor="rgba(0,0,0,0)", paper_bgcolor="rgba(0,0,0,0)")
        fig_cpu.update_xaxes(showgrid=True, gridcolor="#334155")
        fig_cpu.update_yaxes(showgrid=True, gridcolor="#334155")
        st.plotly_chart(fig_cpu, use_container_width=True)
    else:
        st.info("No CPU data yet.")

st.divider()


# ═══════════════════════════════════════════════════════════════════════════════
# Row 4: Signal correlations + Feature importance
# ═══════════════════════════════════════════════════════════════════════════════
c_corr, c_fi = st.columns([1, 1])

with c_corr:
    st.markdown('<div class="rs-section"> Signal Correlation Flags</div>', unsafe_allow_html=True)

    def corr_badge(label: str, active: bool) -> str:
        cls = "corr-on" if active else "corr-off"
        icon = "" if active else ""
        return f'<span class="corr-flag {cls}">{icon} {label}</span>'

    last_row = df.iloc[-1] if not df.empty else {}
    flags_html = ""
    flags_html += corr_badge("Entropy+IO Corr",  last_joint_io)
    flags_html += corr_badge("Ext Change",        last_ext > 0)
    flags_html += corr_badge("Rapid Rename",      last_renames > 2)
    flags_html += corr_badge("Entropy Spike",     last_entropy > 7.0)
    flags_html += corr_badge("IO Burst",          last_write > 30)
    flags_html += corr_badge("CPU Spike",         last_cpu > 40)
    st.markdown(flags_html, unsafe_allow_html=True)

    st.markdown('<div class="rs-section" style="margin-top:16px"> Active Alerts</div>',
                unsafe_allow_html=True)
    if not df_al.empty:
        ra = df_al[df_al["alert"] == "RANSOMWARE_ALERT"].tail(15).iloc[::-1]
        if not ra.empty:
            ra_display = ra[["timestamp","file","entropy","alert"]].copy()
            ra_display["entropy"] = ra_display["entropy"].round(3)
            st.dataframe(ra_display, use_container_width=True, hide_index=True)
        else:
            st.success(" No ransomware alerts")
    else:
        st.info("No alert log.")

with c_fi:
    st.markdown('<div class="rs-section"> Feature Importance (RandomForest)</div>',
                unsafe_allow_html=True)
    if ml_res and "feature_importance" in ml_res and PLOTLY_OK:
        fi = ml_res["feature_importance"]
        sorted_fi = sorted(fi.items(), key=lambda x: x[1], reverse=True)
        labels = [k.replace("_"," ") for k,v in sorted_fi]
        vals   = [v for _,v in sorted_fi]
        colors = ["#dc2626" if v > 0.20 else "#2563eb" if v > 0.10 else "#94a3b8" for v in vals]
        fig_fi = go.Figure(go.Bar(
            x=vals, y=labels, orientation="h",
            marker_color=colors,
            text=[f"{v:.3f}" for v in vals],
            textposition="outside",
            textfont=dict(color="#e2e8f0"),
        ))
        fig_fi.update_layout(height=320, margin=dict(l=10,r=60,t=10,b=20),
                             xaxis_title="Importance",
                             plot_bgcolor="rgba(0,0,0,0)", paper_bgcolor="rgba(0,0,0,0)")
        fig_fi.update_yaxes(autorange="reversed")
        fig_fi.update_xaxes(showgrid=True, gridcolor="#334155")
        st.plotly_chart(fig_fi, use_container_width=True)
    else:
        st.info("Train model first: `python ml/train_model.py`")

st.divider()


# ═══════════════════════════════════════════════════════════════════════════════
# Row 5: Incident panel
# ═══════════════════════════════════════════════════════════════════════════════
st.markdown('<div class="rs-section">🗂️ Correlated Incidents</div>', unsafe_allow_html=True)
if incidents:
    for inc in reversed(incidents[-5:]):
        sev  = inc.get("severity", "LOW")
        sc2  = SEVERITY_COLORS.get(sev, "#64748b")
        html = (
            f'<div class="inc-card" style="border-left:4px solid {sc2}">'
            f'<b style="color:{sc2}">{inc.get("incident_id","")}</b> &nbsp;|&nbsp; '
            f'<b>{sev}</b> &nbsp;|&nbsp; {inc.get("alert_count",0)} alerts &nbsp;|&nbsp; '
            f'{inc.get("start_time","")[:19]} → {inc.get("end_time","")[:19]}'
            f'</div>'
        )
        st.markdown(html, unsafe_allow_html=True)
else:
    st.info("No correlated incidents yet. Incidents appear when multiple HIGH/CRITICAL alerts fire within 60s.")

st.divider()


# ═══════════════════════════════════════════════════════════════════════════════
# Row 6: Forensics log
# ═══════════════════════════════════════════════════════════════════════════════
st.markdown('<div class="rs-section"> Forensics Event Log</div>', unsafe_allow_html=True)
if not df.empty:
    display_df = df.copy()
    if show_alerts_only:
        display_df = display_df[display_df["alert"] == "RANSOMWARE_ALERT"]
    if sev_filter and "severity" in display_df.columns:
        display_df = display_df[display_df["severity"].isin(sev_filter)]

    cols_show = [c for c in ["timestamp","file","entropy_bits","risk_score","severity",
                              "io_write_mb","cpu_percent","rename_events","ext_changes","alert"]
                 if c in display_df.columns]

    if not display_df.empty:
        show = display_df[cols_show].iloc[::-1].head(log_tail)
        # Color-code rows - use background styling for alert type
        st.dataframe(show, use_container_width=True, hide_index=True)
        csv_bytes = display_df[cols_show].to_csv(index=False).encode()
        st.download_button(
            "⬇️ Export Forensics CSV",
            data=csv_bytes,
            file_name=f"ransomshield_forensics_{datetime.datetime.now().strftime('%Y%m%dT%H%M%S')}.csv",
            mime="text/csv",
        )
    else:
        st.info("No events match current filters.")
else:
    st.info("No log data yet. Start the monitor: `python detector/monitor.py`")

st.divider()


# ═══════════════════════════════════════════════════════════════════════════════
# Row 7: ML performance (Table 4.1 for report Chapter 4)
# ═══════════════════════════════════════════════════════════════════════════════
if ml_res:
    st.markdown('<div class="rs-section"> ML Model Performance</div>',
                unsafe_allow_html=True)
    mc = st.columns(7)
    for col, (k, lbl) in zip(mc, [
        ("accuracy","Accuracy"), ("precision","Precision"), ("recall","Recall"),
        ("f1_score","F1 Score"), ("roc_auc","ROC AUC"),
        ("cv_f1_mean","CV F1 Mean"), ("false_positive_rate","FPR"),
    ]):
        with col:
            val = ml_res.get(k, 0)
            st.metric(lbl, f"{val:.4f}")

    # Confusion matrix
    if "confusion_matrix" in ml_res and PLOTLY_OK:
        cm = ml_res["confusion_matrix"]
        fig_cm = go.Figure(go.Heatmap(
            z=cm, x=["Benign","Ransomware"], y=["Benign","Ransomware"],
            colorscale="Blues", showscale=False,
            text=[[str(cm[i][j]) for j in range(2)] for i in range(2)],
            texttemplate="%{text}", textfont={"size":18},
        ))
        fig_cm.update_layout(
            title="Figure 4.3: Confusion Matrix",
            height=280, width=320,
            margin=dict(l=60,r=20,t=40,b=60),
            xaxis_title="Predicted", yaxis_title="Actual",
        )
        st.plotly_chart(fig_cm)
