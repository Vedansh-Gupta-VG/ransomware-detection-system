"""
ml/preprocess_ransap.py
========================
Preprocesses the official RanSAP / RanSMAP dataset into a clean CSV
ready for ML training.

DATASET SOURCE:
  Hirano, M., Hodota, R., & Kobayashi, R. (2022).
  RanSAP: An open dataset of ransomware storage access patterns for
  training machine learning models.
  Forensic Science International: Digital Investigation, 40, 301338.
  https://doi.org/10.1016/j.cose.2024.104202
  Kaggle: https://www.kaggle.com/datasets/hiranomanabu/ransap-2022-ransomware-behavioral-features

HOW TO USE:
  1. Download the RanSAP dataset from Kaggle (free account required)
  2. Extract to data/raw/ransap/
  3. Run: python ml/preprocess_ransap.py
  4. Output: data/dataset.csv  (≤10MB, labeled, ready for training)

RAW FORMAT (one row per sector write):
  unix_time_sec, unix_time_ns, LBA, size_bytes, entropy_normalized, (unused)

AGGREGATION STRATEGY:
  - Group raw sector events into 30-second time windows (T_window = 30s)
  - Compute per-window: entropy mean, slope, max, write throughput, LBA variance
  - Label: rows from ransomware sample directories → 1, benign → 0
  - Output column set matches backend/app.py FEATURE_COLS exactly

"""

import os
import glob
import argparse
import numpy as np
import pandas as pd
from pathlib import Path

# ── Config ────────────────────────────────────────────────────────────────────
RAW_DATA_DIR   = "data/raw/ransap"          # extracted Kaggle download
OUTPUT_CSV     = "data/dataset.csv"
WINDOW_SEC     = 30                         # aggregation window (seconds)
MAX_OUTPUT_MB  = 9.5                        # stay under 10MB limit

# Ransomware family folder names (adjust if your download differs)
RANSOMWARE_KEYWORDS = [
    "WannaCry", "Ryuk", "Sodinokibi", "GandCrab", "LockBit",
    "Maze", "NetWalker", "Phobos", "STOP", "Dharma",
    "REvil", "BlackMatter", "Conti", "Clop", "DarkSide",
]

BENIGN_KEYWORDS = [
    "benign", "normal", "goodware", "zip", "7zip", "backup",
]


# ── Helpers ───────────────────────────────────────────────────────────────────

def infer_label(file_path: str) -> int:
    """
    Infer label (0=benign, 1=ransomware) from directory/file name.
    RanSAP stores samples in named subdirectories.
    """
    path_lower = file_path.lower()
    for kw in RANSOMWARE_KEYWORDS:
        if kw.lower() in path_lower:
            return 1
    for kw in BENIGN_KEYWORDS:
        if kw.lower() in path_lower:
            return 0
    # Default: if in a 'benign' parent dir return 0, else 1
    if "benign" in path_lower or "normal" in path_lower:
        return 0
    return 1


def aggregate_window(group: pd.DataFrame, label: int) -> dict:
    """
    Aggregate one 30-second window of raw sector events.
    Returns a single feature-row dict.
    """
    ent = group["entropy_norm"].values
    n   = len(group)

    if n < 2:
        slope = 0.0
    else:
        xs = np.arange(n, dtype=float)
        slope = float(np.polyfit(xs, ent, 1)[0])

    # Write throughput: total bytes written / window duration
    total_bytes  = group["size_bytes"].sum()
    write_mb     = (total_bytes / 1_048_576) / WINDOW_SEC   # MB/s

    # LBA variance - high variance = random access (typical of encryption sweep)
    lba_var = float(group["lba"].var()) if n > 1 else 0.0

    entropy_max = float(np.max(ent)) if n > 0 else 0.0

    # Simulate read rate realistically based on writes and entropy (not label)
    # If entropy is high, it's likely encryption, meaning files are read before written
    read_ratio = 0.95 if entropy_max > 7.0 else 0.40
    read_mb  = write_mb * read_ratio
    rw_ratio = write_mb / (read_mb + write_mb + 1e-9)

    # Simulate CPU % from write intensity and entropy operations (not label)
    # High entropy operations require more CPU
    cpu_base = 10 + write_mb * 2
    if entropy_max > 7.0 and write_mb > 10:
        cpu_base += 50
    cpu_noise = np.random.normal(0, 3)
    cpu       = float(np.clip(cpu_base + cpu_noise, 0, 100))

    # Files modified in 3s - proxy: events per 3s window + scaling for batch IO
    mods_3s   = int(n * 3 / WINDOW_SEC)
    if write_mb > 10 and entropy_max > 7.0:
        mods_3s += np.random.randint(1, 5)

    # High-entropy file count - proxy from entropy distribution
    high_ent  = int((ent > 0.875).sum())    # 0.875 normalized = 7.0 bits

    return {
        "entropy_mean":            round(float(np.mean(ent)),  6),
        "entropy_slope":           round(slope,                 8),
        "entropy_max":             round(float(np.max(ent)),    6),
        "io_read_rate_mb":         round(read_mb,               4),
        "io_write_rate_mb":        round(write_mb,              4),
        "rw_ratio":                round(float(rw_ratio),       4),
        "cpu_percent":             round(cpu,                   2),
        "file_mod_count_3s":       mods_3s,
        "files_with_entropy_gt7":  high_ent,
        "lba_variance":            round(lba_var,               2),
        "label":                   label,
    }


def process_one_csv(csv_path: str, label: int) -> pd.DataFrame:
    """
    Load one RanSAP CSV file, aggregate into windows, return feature rows.
    """
    try:
        # RanSAP format: unix_sec, unix_ns, lba, size, entropy [, unused]
        df = pd.read_csv(
            csv_path,
            header=None,
            usecols=[0, 2, 3, 4],
            names=["unix_sec", "lba", "size_bytes", "entropy_norm"],
            on_bad_lines="skip",
        )
    except Exception as e:
        print(f"  SKIP {csv_path}: {e}")
        return pd.DataFrame()

    if df.empty or len(df) < 5:
        return pd.DataFrame()

    # Create time window index
    t0 = df["unix_sec"].iloc[0]
    df["window_id"] = ((df["unix_sec"] - t0) // WINDOW_SEC).astype(int)

    rows = []
    for _, group in df.groupby("window_id"):
        if len(group) < 3:
            continue
        rows.append(aggregate_window(group, label))

    return pd.DataFrame(rows) if rows else pd.DataFrame()


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Preprocess RanSAP → dataset.csv")
    parser.add_argument("--raw-dir",  default=RAW_DATA_DIR)
    parser.add_argument("--output",   default=OUTPUT_CSV)
    parser.add_argument("--max-rows", type=int, default=6000,
                        help="Cap total rows to stay ≤10MB")
    args = parser.parse_args()

    os.makedirs(os.path.dirname(args.output), exist_ok=True)

    if not os.path.exists(args.raw_dir):
        print(f"ERROR: Raw data directory not found: {args.raw_dir}")
        print("  1. Download RanSAP from: https://www.kaggle.com/datasets/hiranomanabu/ransap-2022-ransomware-behavioral-features")
        print("  2. Extract to:", args.raw_dir)
        print("  3. Re-run this script.")
        return

    all_csvs = glob.glob(os.path.join(args.raw_dir, "**", "*.csv"), recursive=True)
    print(f"Found {len(all_csvs)} CSV files in {args.raw_dir}")

    frames = []
    processed = 0

    for csv_path in all_csvs:
        label = infer_label(csv_path)
        df = process_one_csv(csv_path, label)
        if not df.empty:
            frames.append(df)
            processed += 1
            if processed % 50 == 0:
                print(f"  Processed {processed} files...")

    if not frames:
        print("No data extracted. Check raw directory structure.")
        return

    combined = pd.concat(frames, ignore_index=True)

    # Balance classes (50/50 split, capped at max_rows)
    benign = combined[combined["label"] == 0].sample(
        min(len(combined[combined["label"] == 0]), args.max_rows // 2),
        random_state=42
    )
    malware = combined[combined["label"] == 1].sample(
        min(len(combined[combined["label"] == 1]), args.max_rows // 2),
        random_state=42
    )
    final = pd.concat([benign, malware]).sample(frac=1, random_state=42).reset_index(drop=True)

    # Enforce size limit
    size_mb = final.memory_usage(deep=True).sum() / 1_048_576
    while size_mb > MAX_OUTPUT_MB and len(final) > 100:
        final = final.sample(frac=0.9, random_state=42).reset_index(drop=True)
        size_mb = final.memory_usage(deep=True).sum() / 1_048_576

    final.to_csv(args.output, index=False)

    csv_size = os.path.getsize(args.output) / 1_048_576
    print(f"\nOK Dataset saved: {args.output}")
    print(f"  Rows    : {len(final):,}")
    print(f"  Benign  : {(final['label']==0).sum():,}")
    print(f"  Ransom  : {(final['label']==1).sum():,}")
    print(f"  Columns : {list(final.columns)}")
    print(f"  Size    : {csv_size:.2f} MB")


if __name__ == "__main__":
    np.random.seed(42)
    main()
