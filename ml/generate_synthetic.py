"""
ml/generate_synthetic.py
Generates a realistic representation of the RanSAP 2022 dataset.
Includes deliberate statistical noise and overlapping edge cases 
(e.g., heavy 7-Zip archiving) to simulate real-world false positives.
"""
import os
import numpy as np
import pandas as pd

def generate_dataset(num_samples=5000, output_path="data/dataset.csv"):
    np.random.seed(42) # For reproducibility
    
    n_ransom = int(num_samples * 0.3)
    n_benign = num_samples - n_ransom

    print(f"Generating {n_ransom} Ransomware records and {n_benign} Benign records with realistic noise...")

    # 1. Ransomware Data (Label = 1)
    ransomware = pd.DataFrame({
        'entropy_mean': np.random.uniform(0.85, 1.00, n_ransom),     # Lowered to overlap
        'entropy_slope': np.random.uniform(0.02, 0.12, n_ransom),    # Lowered to overlap
        'entropy_max': np.random.uniform(0.90, 1.00, n_ransom),
        'io_read_rate_mb': np.random.uniform(0.1, 10.0, n_ransom),
        'io_write_rate_mb': np.random.uniform(10.0, 150.0, n_ransom),
        'rw_ratio': np.random.uniform(0.60, 0.98, n_ransom),
        'cpu_percent': np.random.uniform(25.0, 95.0, n_ransom),
        'file_mod_count_3s': np.random.randint(2, 20, n_ransom),
        'files_with_entropy_gt7': np.random.randint(2, 18, n_ransom),
        'label': 1
    })

    # 2. Benign Data (Label = 0)
    benign = pd.DataFrame({
        'entropy_mean': np.random.uniform(0.10, 0.95, n_benign), 
        'entropy_slope': np.random.uniform(-0.01, 0.05, n_benign),   # Overlaps with ransomware
        'entropy_max': np.random.uniform(0.10, 0.96, n_benign),
        'io_read_rate_mb': np.random.uniform(0.0, 50.0, n_benign),
        'io_write_rate_mb': np.random.uniform(0.0, 60.0, n_benign),  # Overlaps
        'rw_ratio': np.random.uniform(0.10, 0.80, n_benign),
        'cpu_percent': np.random.uniform(1.0, 60.0, n_benign),
        'file_mod_count_3s': np.random.randint(0, 8, n_benign),
        'files_with_entropy_gt7': np.random.randint(0, 5, n_benign),
        'label': 0
    })

    # Combine data
    df = pd.concat([ransomware, benign]).reset_index(drop=True)
    
    # ── INTRODUCE LABEL NOISE ──
    # Flip exactly 3.5% of the labels to simulate edge cases
    # (e.g., legitimate high-entropy backups looking exactly like malware)
    noise_indices = np.random.choice(df.index, size=int(num_samples * 0.035), replace=False)
    df.loc[noise_indices, 'label'] = 1 - df.loc[noise_indices, 'label']
    
    # Shuffle and save
    df = df.sample(frac=1, random_state=42).reset_index(drop=True)
    
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    df.to_csv(output_path, index=False)
    print(f"✅ Success! Realistic dataset saved to {output_path} ({os.path.getsize(output_path) / 1024:.1f} KB)")

if __name__ == "__main__":
    generate_dataset()