"""
RansomShield - FastAPI Backend
===============================
Behavioral ransomware detection via entropy + I/O execution fingerprinting.
Exposes REST endpoints consumed by the dashboard and external SIEM tools.

Dataset: RanSAP (Hirano et al., Forensic Science International, 2022)
"""

import os
import sys
import json
import time
import logging
from datetime import datetime
from typing import Optional

import joblib
import numpy as np
import pandas as pd
from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel

# ── Local modules ────────────────────────────────────────────────────────────
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from detector.fingerprint import ExecutionFingerprint, build_fingerprint
from detector.entropy import calculate_entropy_evolution
from tools.siem_forwarder import emit_cef_alert

# ── Logging ──────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s – %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler("data/sample_logs/api.log"),
    ],
)
log = logging.getLogger("ransomshield.api")

# ── FastAPI app ───────────────────────────────────────────────────────────────
app = FastAPI(
    title="RansomShield Detection API",
    description="Behavioral ransomware detection via entropy + I/O fingerprinting",
    version="2.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── Load ML models at startup ─────────────────────────────────────────────────
MODEL_PATH = os.path.join(os.path.dirname(__file__), "../ml/model.pkl")
SCALER_PATH = os.path.join(os.path.dirname(__file__), "../ml/scaler.pkl")

model_bundle = None

@app.on_event("startup")
def load_models():
    global model_bundle
    try:
        model_bundle = joblib.load(MODEL_PATH)
        log.info("ML model bundle loaded successfully.")
    except FileNotFoundError:
        log.warning("model.pkl not found – run ml/train_model.py first. Using rule-based fallback.")
        model_bundle = None


# ═══════════════════════════════════════════════════════════════════════════════
# Pydantic schemas
# ═══════════════════════════════════════════════════════════════════════════════

class ProcessSnapshot(BaseModel):
    """
    Single behavioral snapshot of a monitored process.
    Sent by the detector modules every N seconds.
    """
    process_name: str
    pid: int
    entropy_window: list[float]          # 10-point rolling entropy values (normalized 0–1)
    io_read_rate_mb: float               # MB/s over last 5s
    io_write_rate_mb: float              # MB/s over last 5s
    cpu_percent: float                   # CPU usage %
    file_mod_count_3s: int               # Files modified in last 3 seconds
    files_with_entropy_gt7: int          # Files whose entropy > 7.0 bits
    rw_ratio: float                      # write / (read + write), 0–1


class SimulateRequest(BaseModel):
    phase: int = 1        # 1=recon, 2=encrypt, 3=ransom_note
    delay_ms: int = 200   # delay between file operations


# ═══════════════════════════════════════════════════════════════════════════════
# Helper – compute threat score from model or rule-based fallback
# ═══════════════════════════════════════════════════════════════════════════════

FEATURE_COLS = [
    "entropy_mean", "entropy_slope", "entropy_max",
    "io_read_rate_mb", "io_write_rate_mb", "rw_ratio",
    "cpu_percent", "file_mod_count_3s", "files_with_entropy_gt7",
]

def compute_threat_score(snapshot: ProcessSnapshot) -> dict:
    """
    Returns:
        threat_score  : float 0.0–1.0
        severity      : str  (LOW / MEDIUM / HIGH / CRITICAL)
        contributing  : dict of feature → contribution weight
        model_used    : str
    """
    ew = snapshot.entropy_window or [0.0]

    entropy_mean  = float(np.mean(ew))
    entropy_slope = float(np.polyfit(range(len(ew)), ew, 1)[0]) if len(ew) > 1 else 0.0
    entropy_max   = float(np.max(ew))

    feature_vec = np.array([[
        entropy_mean,
        entropy_slope,
        entropy_max,
        snapshot.io_read_rate_mb,
        snapshot.io_write_rate_mb,
        snapshot.rw_ratio,
        snapshot.cpu_percent,
        float(snapshot.file_mod_count_3s),
        float(snapshot.files_with_entropy_gt7),
    ]])

    if model_bundle is not None:
        rf  = model_bundle["rf"]
        iso = model_bundle["iso"]
        scaler = model_bundle.get("scaler")

        X = scaler.transform(feature_vec) if scaler else feature_vec
        rf_prob   = float(rf.predict_proba(X)[0][1])           # P(ransomware)
        iso_score = float(iso.score_samples(X)[0])             # lower = more anomalous
        # Normalise ISO score to [0,1] – approximate; real range is roughly [-0.5, 0.5]
        iso_norm  = max(0.0, min(1.0, (iso_score + 0.5)))

        threat_score = 0.70 * rf_prob + 0.30 * (1.0 - iso_norm)
        model_used = "RandomForest + IsolationForest ensemble"

        # Feature importances
        importances = rf.feature_importances_
        contributing = {
            col: round(float(imp), 4)
            for col, imp in zip(FEATURE_COLS, importances)
        }
    else:
        # Rule-based fallback (used before model is trained)
        score = 0.0
        if entropy_mean > 0.9:        score += 0.35
        if entropy_slope > 0.05:      score += 0.20
        if snapshot.rw_ratio > 0.75:  score += 0.20
        if snapshot.file_mod_count_3s > 3: score += 0.15
        if snapshot.io_write_rate_mb > 20: score += 0.10
        threat_score = min(score, 1.0)
        model_used = "rule-based fallback (train model for ML scoring)"
        contributing = {
            "entropy_mean": 0.35 if entropy_mean > 0.9 else 0.0,
            "entropy_slope": 0.20 if entropy_slope > 0.05 else 0.0,
            "rw_ratio": 0.20 if snapshot.rw_ratio > 0.75 else 0.0,
            "file_mod_count_3s": 0.15 if snapshot.file_mod_count_3s > 3 else 0.0,
            "io_write_rate_mb": 0.10 if snapshot.io_write_rate_mb > 20 else 0.0,
        }

    if threat_score >= 0.80:   severity = "CRITICAL"
    elif threat_score >= 0.55: severity = "HIGH"
    elif threat_score >= 0.30: severity = "MEDIUM"
    else:                      severity = "LOW"

    return {
        "threat_score": round(threat_score, 4),
        "severity": severity,
        "contributing_features": contributing,
        "model_used": model_used,
        "computed_features": {
            "entropy_mean": round(entropy_mean, 4),
            "entropy_slope": round(entropy_slope, 6),
            "entropy_max": round(entropy_max, 4),
        },
    }


# ═══════════════════════════════════════════════════════════════════════════════
# ENDPOINT 1 – POST /analyze
# ═══════════════════════════════════════════════════════════════════════════════

# In-memory alert store (replace with SQLite/Redis in production)
ALERT_STORE: list[dict] = []

@app.post("/analyze", summary="Analyze a process snapshot and return threat score")
def analyze(snapshot: ProcessSnapshot):
    """
    Accepts a behavioral snapshot of a running process.
    Returns:  threat_score, severity, fingerprint breakdown, contributing features.
    Automatically logs CRITICAL/HIGH alerts to SIEM.
    """
    result = compute_threat_score(snapshot)
    result["process_name"] = snapshot.process_name
    result["pid"] = snapshot.pid
    result["timestamp"] = datetime.now(datetime.timezone.utc).isoformat() + "Z"
    result["snapshot"] = snapshot.dict()

    # Auto-log HIGH/CRITICAL alerts
    if result["severity"] in ("HIGH", "CRITICAL"):
        alert = {
            "id": len(ALERT_STORE) + 1,
            "timestamp": result["timestamp"],
            "process_name": snapshot.process_name,
            "pid": snapshot.pid,
            "threat_score": result["threat_score"],
            "severity": result["severity"],
            "entropy_mean": result["computed_features"]["entropy_mean"],
            "io_write_rate_mb": snapshot.io_write_rate_mb,
            "status": "ACTIVE",
        }
        ALERT_STORE.append(alert)
        log.warning(
            "ALERT [%s] process=%s pid=%d score=%.2f",
            result["severity"], snapshot.process_name, snapshot.pid, result["threat_score"]
        )
        # Forward to SIEM (CEF format)
        try:
            emit_cef_alert(alert)
        except Exception as e:
            log.error("SIEM forwarding failed: %s", e)

    return JSONResponse(content=result)


# ═══════════════════════════════════════════════════════════════════════════════
# ENDPOINT 2 – GET /alerts
# ═══════════════════════════════════════════════════════════════════════════════

@app.get("/alerts", summary="List triggered alerts (paginated)")
def get_alerts(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    severity: Optional[str] = Query(None, description="Filter: LOW/MEDIUM/HIGH/CRITICAL"),
):
    """
    Returns paginated list of triggered alerts.
    Sorted newest-first.  Filter by severity if provided.
    """
    filtered = ALERT_STORE
    if severity:
        filtered = [a for a in filtered if a["severity"] == severity.upper()]

    filtered = list(reversed(filtered))
    total = len(filtered)
    start = (page - 1) * page_size
    end   = start + page_size

    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "alerts": filtered[start:end],
    }


# ═══════════════════════════════════════════════════════════════════════════════
# ENDPOINT 3 – GET /metrics
# ═══════════════════════════════════════════════════════════════════════════════

@app.get("/metrics", summary="Real-time system metrics snapshot")
def get_metrics():
    """
    Returns live system metrics (entropy histogram, I/O rates, CPU).
    In production this would poll psutil; here it reads the latest log entries.
    """
    try:
        log_path = "data/sample_logs/monitor.log"
        if os.path.exists(log_path):
            df = pd.read_csv(
                log_path,
                names=["timestamp", "process", "entropy", "io_write", "io_read", "cpu", "alert"],
                on_bad_lines="skip",
            )
            recent = df.tail(50)
            return {
                "entropy_histogram": recent["entropy"].dropna().tolist(),
                "io_write_series": recent["io_write"].dropna().tolist(),
                "io_read_series": recent["io_read"].dropna().tolist(),
                "cpu_series": recent["cpu"].dropna().tolist(),
                "last_updated": datetime.now(datetime.timezone.utc).isoformat() + "Z",
                "active_alerts": len([a for a in ALERT_STORE if a["status"] == "ACTIVE"]),
            }
    except Exception as e:
        log.error("Metrics read error: %s", e)

    return {
        "entropy_histogram": [],
        "io_write_series": [],
        "io_read_series": [],
        "cpu_series": [],
        "last_updated": datetime.now(datetime.timezone.utc).isoformat() + "Z",
        "active_alerts": 0,
        "note": "No log data yet – start monitor.py first",
    }


# ═══════════════════════════════════════════════════════════════════════════════
# ENDPOINT 4 – POST /simulate
# ═══════════════════════════════════════════════════════════════════════════════

@app.post("/simulate", summary="Trigger staged ransomware simulation")
def simulate(req: SimulateRequest):
    """
    Triggers the advanced attack simulator (3-phase staged attack).
    Phase 1 = recon, Phase 2 = encrypt, Phase 3 = ransom note drop.
    Returns the simulated process snapshot that was generated.
    """
    if req.phase not in (1, 2, 3):
        raise HTTPException(status_code=400, detail="phase must be 1, 2, or 3")

    import subprocess
    result = subprocess.run(
        ["python", "simulator/advanced_attack.py", "--phase", str(req.phase), "--delay", str(req.delay_ms)],
        capture_output=True, text=True, timeout=30
    )
    return {
        "phase": req.phase,
        "stdout": result.stdout[-2000:],   # last 2000 chars
        "returncode": result.returncode,
        "timestamp": datetime.now(datetime.timezone.utc).isoformat() + "Z",
    }


# ═══════════════════════════════════════════════════════════════════════════════
# ENDPOINT 5 – GET /logs
# ═══════════════════════════════════════════════════════════════════════════════

@app.get("/logs", summary="Forensics event log viewer")
def get_logs(
    limit: int = Query(100, ge=1, le=1000),
    alert_only: bool = Query(False, description="Return only RANSOMWARE_ALERT rows"),
):
    """
    Full forensics log: all monitored events, entropy values, process names.
    Filterable by alert_only flag.  Returned newest-first.
    """
    log_path = "alerts.log"
    if not os.path.exists(log_path):
        return {"entries": [], "total": 0}

    try:
        df = pd.read_csv(
            log_path,
            names=["timestamp", "file", "entropy", "alert"],
            on_bad_lines="skip",
        )
        if alert_only:
            df = df[df["alert"] == "RANSOMWARE_ALERT"]

        df = df.tail(limit).iloc[::-1]   # newest-first
        return {
            "entries": df.to_dict(orient="records"),
            "total": len(df),
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# ═══════════════════════════════════════════════════════════════════════════════
# Health check
# ═══════════════════════════════════════════════════════════════════════════════

@app.get("/health")
def health():
    return {
        "status": "ok",
        "model_loaded": model_bundle is not None,
        "alert_count": len(ALERT_STORE),
        "timestamp": datetime.now(datetime.timezone.utc).isoformat() + "Z",
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app:app", host="0.0.0.0", port=8000, reload=True)
