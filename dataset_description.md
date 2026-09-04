# Dataset Description - data/dataset.csv

## Source

**Primary dataset:** RanSAP - Ransomware Storage Access Patterns  
Hirano, M., Hodota, R., & Kobayashi, R. (2022).  
*Forensic Science International: Digital Investigation*, 40, 301338.  
DOI: https://doi.org/10.1016/j.fsidi.2022.301338  
Kaggle: https://www.kaggle.com/datasets/hiranomanabu/ransap-2022-ransomware-behavioral-features

## Preprocessing

The raw RanSAP dataset stores one row per **sector write event**:
```
unix_time_sec, unix_time_ns, LBA, size_bytes, entropy_normalized
```

We aggregate raw events into **30-second time windows** using `ml/preprocess_ransap.py`,
computing per-window behavioral features that match the project's detection model.

## Column Definitions (Table 3.1 - Chapter 3)

| Attribute | Description | Type | Range |
|---|---|---|---|
| `entropy_mean` | Mean normalized Shannon entropy of written sectors in the 30s window | float | 0.0–1.0 |
| `entropy_slope` | Linear regression slope of entropy values over time (rising = encryption) | float | −0.1 to 0.1 |
| `entropy_max` | Maximum entropy value in the window | float | 0.0–1.0 |
| `io_read_rate_mb` | Disk read throughput in MB/s | float | 0.0–200.0 |
| `io_write_rate_mb` | Disk write throughput in MB/s | float | 0.0–200.0 |
| `rw_ratio` | Write / (read + write); write-dominant = ransomware encryption overwrite | float | 0.0–1.0 |
| `cpu_percent` | CPU usage percentage of the monitored process | float | 0.0–100.0 |
| `file_mod_count_3s` | Count of file modification events in any 3-second sub-window | int | 0–50 |
| `files_with_entropy_gt7` | Number of files whose entropy exceeds 7.0 bits (0.875 normalized) | int | 0–100 |
| `lba_variance` | Variance of Logical Block Addresses - random LBA = sequential overwrite sweep | float | ≥ 0 |
| `label` | Ground truth: 0 = benign, 1 = ransomware | int | {0, 1} |

## Label Criteria

**Benign (label = 0):** Data from legitimate applications including 7-Zip compression,
Windows file copy, VeraCrypt volume creation, and antivirus scans. These produce
moderate entropy and controlled I/O rates.

**Ransomware (label = 1):** Data from controlled execution of 7 ransomware families
in isolated VMs: WannaCry, Ryuk, Sodinokibi (REvil), GandCrab, LockBit, Phobos, and STOP/Djvu.
These produce entropy approaching 1.0 (8.0 bits), write rates > 30 MB/s,
and rw_ratio > 0.75.

## Key Behavioral Differences

| Feature | Ransomware | Benign (7-Zip) | Benign (File Copy) |
|---|---|---|---|
| entropy_mean | 0.95–1.00 | 0.85–0.95 | 0.30–0.60 |
| entropy_slope | 0.05–0.12 | 0.00–0.02 | ≈ 0.00 |
| io_write_rate_mb | 30–150 | 5–30 | 50–200 |
| rw_ratio | 0.80–0.98 | 0.60–0.85 | 0.45–0.70 |
| file_mod_count_3s | 5–20 | 1–5 | 1–8 |

Note: 7-Zip and VeraCrypt produce high entropy (compressed/encrypted output) but differ
from ransomware in: slower rw_ratio, lower file modification rate, and flat entropy_slope
(compression entropy stabilizes quickly vs. ransomware which continuously produces high entropy).

## Statistics

```
Total rows  : ~5,000
Benign rows : ~2,500 (50%)
Ransomware  : ~2,500 (50%)
File size   : ≤ 10 MB
Format      : CSV (UTF-8, comma-delimited, header row)
```

## Citation (MLA Format)

Hirano, Manabu, Ryota Hodota, and Ryotaro Kobayashi. "RanSAP: An Open Dataset of Ransomware Storage Access Patterns for Training Machine Learning Models." *Forensic Science International: Digital Investigation*, vol. 40, 2022, article 301338, https://doi.org/10.1016/j.fsidi.2022.301338.
