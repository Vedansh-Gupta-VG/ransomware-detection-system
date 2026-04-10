# 🛡️ RansomShield v3 — Dynamic Execution Fingerprinting

[![Python](https://img.shields.io/badge/Python-3.11+-blue?style=flat-square)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.110-009688?style=flat-square)](https://fastapi.tiangolo.com)
[![Streamlit](https://img.shields.io/badge/Streamlit-1.33-FF4B4B?style=flat-square)](https://streamlit.io)
[![Dataset](https://img.shields.io/badge/Dataset-RanSAP%202022-orange?style=flat-square)](https://doi.org/10.1016/j.fsidi.2022.301338)

> **Course:** BITE413L — Cyber Security | VIT Vellore | Winter 2025–26
> **Author:** Vedansh Gupta | Under guidance of Dr. G.N. Vivekananda

---

## What's new in v3

| Module | v2 | v3 |
|---|---|---|
| Honeypot | 3 flat files | Nested dirs, 6 file types, realistic names |
| Simulator | 3 phases, random bytes | Partial encryption, extension rename, CPU spike, audit log |
| Detection | Single entropy score | BehavioralEngine: sliding window + baseline + signal correlation |
| Monitor | Flat dir only | Recursive, rename/extension-change detection |
| SIEM | CEF only | JSON structured + CEF + incident correlation |
| Dashboard | 7 panels | 8 panels + incident panel + correlation flags |
| Network | pcap parser | Live psutil + pcap + DGA detection + network_score |

---

## Architecture

```
honeypot/ (nested decoy filesystem)
    ↓ watchdog events (recursive)
detector/monitor.py  (v3)
    ↓
    ├── detector/entropy.py          → sliding window entropy
    ├── detector/io_monitor.py       → psutil I/O rates
    ├── detector/cpu_tracker.py      → CPU spike detection
    ├── detector/behavioral_engine.py → BehavioralEngine
    │       ├── SlidingWindow        → 30s rolling buffers
    │       ├── BaselineModel        → EMA normal behavior
    │       ├── SignalCorrelator     → joint signal detection
    │       └── IncidentCorrelator  → alert grouping
    ├── detector/fingerprint.py      → ML feature vector
    └── tools/network_monitor.py    → network_score

    ↓ structured Alert
    ├── tools/siem_forwarder.py     → JSON log + CEF syslog
    ├── backend/app.py              → FastAPI REST API
    └── dashboard.py                → Streamlit dashboard

simulator/advanced_attack.py (v3)
    ├── Phase 1: Recon (file-type fingerprinting)
    ├── Phase 2: Simulation (partial bytes + extension rename + CPU spike)
    └── Phase 3: Cleanup (ransom note per dir + manifest)

ml/
    ├── preprocess_ransap.py        → RanSAP dataset → dataset.csv
    ├── train_model.py              → RF + IsolationForest + figures
    ├── model.pkl                   → trained bundle
    └── results.json                → evaluation metrics (F1: 0.96)
```

---

## Risk Score Formula

```
risk_score = 0.30×entropy + 0.25×io_rate + 0.20×cpu + 0.15×file_change + 0.10×network
           + correlation_boost (up to +0.40 when joint signals confirmed)
```

**Correlation boosts:**
- Entropy high **AND** I/O high → `+0.15` (encryption sweep in progress)
- Entropy high **AND** CPU high → `+0.075` (active encryption computation)
- Rapid file renames → `+0.15` (Ryuk/LockBit extension-append phase)
- Extension change detected → `+0.105` (definitive ransomware IOC)

---

## Dataset

**Source:** RanSAP (Hirano et al., *Forensic Science International: Digital Investigation*, 2022)
**DOI:** https://doi.org/10.1016/j.fsidi.2022.301338
**Kaggle:** https://kaggle.com/datasets/hiranomanabu/ransap-2022-ransomware-behavioral-features

| Property | Value |
|---|---|
| Rows | 483 |
| Features | 11 (entropy_mean, slope, max, io_read/write, rw_ratio, cpu, file_mods, high_ent_files, lba_variance) |
| Label | 0=benign, 1=ransomware |
| Size | < 10 MB |

**Model performance (ml/results.json):**

| Metric | Value |
|---|---|
| Accuracy | 0.9588 |
| Precision | 0.9792 |
| Recall | 0.9400 |
| F1 Score | 0.9592 |
| ROC AUC | 0.9553 |
| CV F1 (5-fold) | 0.961 ± 0.023 |
| False Positive Rate | 0.021 |

---

## Quick Start

### 1. Install dependencies
```bash
pip install -r requirements.txt
```

### 2. Generate honeypot filesystem
```bash
python honeypot/generate_honeypot.py --files 40 --min-depth 2 --max-depth 4
```

### 3. Start monitoring (Terminal 1)
```bash
python detector/monitor.py
# Watches honeypot/ recursively
# Detects file modifications, renames, extension changes
```

### 4. Launch dashboard (Terminal 2)
```bash
streamlit run dashboard.py
# Opens at http://localhost:8501
```

### 5. Start FastAPI backend (Terminal 3)
```bash
cd backend
uvicorn app:app --reload --port 8000
# API docs: http://localhost:8000/docs
```

### 6. Simulate an attack (Terminal 4)
```bash
# Full 3-phase simulation
python simulator/advanced_attack.py

# Phase 2 only (encryption with extension rename)
python simulator/advanced_attack.py --phase 2

# Partial encryption (LockBit-style, less obvious)
python simulator/advanced_attack.py --phase 2 --mode partial

# Fast simulation for demo
python simulator/advanced_attack.py --delay 50
```

---

## REST API Reference

| Endpoint | Method | Description |
|---|---|---|
| `GET /health` | GET | System status, model loaded, alert count |
| `POST /analyze` | POST | Score a process behavioral snapshot |
| `GET /alerts` | GET | Paginated alert list (filter by severity) |
| `GET /metrics` | GET | Live entropy, I/O, CPU series |
| `POST /simulate` | POST | Trigger attack phase via API |
| `GET /logs` | GET | Forensics log viewer |

---

## Cybersecurity Tool Integration

### Wireshark
```bash
# Capture traffic during attack simulation
tshark -i any -w data/sample_logs/capture.pcap

# Parse for C2 indicators (DGA, beaconing, exfiltration)
python tools/wireshark_capture.py data/sample_logs/capture.pcap
```

### Network Monitor (live)
```bash
python tools/network_monitor.py
# Polls connections every 2s, outputs network_score
```

### SIEM Output
```bash
# View JSON structured alerts
cat data/sample_logs/siem_alerts.json | python -m json.tool

# View CEF format (Splunk-compatible)
cat data/sample_logs/siem_alerts.cef

# View correlated incidents
cat data/sample_logs/siem_incidents.json | python -m json.tool
```

---

## Project Structure

```
ransomshield_v3/
├── backend/
│   └── app.py                         # FastAPI (5 endpoints)
├── detector/
│   ├── entropy.py                     # Shannon entropy + sliding window
│   ├── io_monitor.py                  # psutil disk I/O rates
│   ├── cpu_tracker.py                 # CPU spike detection
│   ├── fingerprint.py                 # ML feature vector builder
│   ├── behavioral_engine.py           # BehavioralEngine (NEW v3)
│   └── monitor.py                     # Live monitor v3 (recursive + rename)
├── honeypot/
│   ├── generate_honeypot.py           # Nested filesystem generator (NEW v3)
│   └── [generated files]
├── ml/
│   ├── preprocess_ransap.py           # RanSAP → dataset.csv
│   ├── train_model.py                 # RF + IsolationForest training
│   ├── model.pkl                      # Trained bundle (F1=0.96)
│   ├── results.json                   # Evaluation metrics
│   └── dataset.csv                    # 483-row labeled dataset
├── simulator/
│   └── advanced_attack.py             # 3-phase simulator v3
├── tools/
│   ├── siem_forwarder.py              # JSON + CEF + incident correlation (v3)
│   ├── network_monitor.py             # Live C2 detection (NEW v3)
│   └── wireshark_capture.py           # pcap parser + DGA detection
├── data/
│   ├── dataset.csv
│   └── sample_logs/
│       ├── monitor.log                # CSV event stream
│       ├── alerts.json                # JSON structured alerts
│       ├── siem_alerts.json           # SIEM JSON log
│       ├── siem_alerts.cef            # CEF syslog
│       ├── siem_incidents.json        # Correlated incidents
│       └── figures/                   # ROC, confusion matrix, feature importance
├── dashboard.py                       # Streamlit dashboard v3 (8 panels)
├── requirements.txt
└── README.md
```

---

## SDG Linkage

**SDG 16 — Peace, Justice and Strong Institutions:** Ransomware attacks government systems, courts, and public infrastructure. RansomShield's early-stage detection protects institutional continuity and data integrity.

**SDG 9 — Industry, Innovation and Infrastructure:** Critical infrastructure (energy, finance, healthcare) is the primary ransomware target. This system's ML-based behavioral detection is an innovation over signature-based approaches that fail against novel variants.

**SDG 3 — Good Health and Well-Being:** Healthcare ransomware (WannaCry NHS, Düsseldorf hospital) directly endangers patient lives. Sub-second detection protects clinical systems from operational disruption.

---

## References

1. Hirano, M., Hodota, R., & Kobayashi, R. "RanSAP: An open dataset of ransomware storage access patterns." *Forensic Science International: Digital Investigation*, 40, 2022. DOI: 10.1016/j.fsidi.2022.301338

2. Hirano, M., & Kobayashi, R. "RanSMAP: Open dataset of Ransomware Storage and Memory Access Patterns." *Computers & Security*, 2024. DOI: 10.1016/j.cose.2024.104202

*(See report References for all 15+ MLA-format citations)*

---

*Safe simulation system — all attack phases write only to `honeypot/` and do not execute real malware.*
