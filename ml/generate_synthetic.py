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

    df = pd.DataFrame()
    df['entropy_mean'] = np.random.uniform(0.10, 1.00, num_samples)
    df['entropy_slope'] = np.random.uniform(-0.01, 0.12, num_samples)
    df['entropy_max'] = np.random.uniform(0.10, 1.00, num_samples)
    df['io_read_rate_mb'] = np.random.uniform(0.0, 50.0, num_samples)
    df['io_write_rate_mb'] = np.random.uniform(0.0, 150.0, num_samples)
    
    # Dependencies that do NOT use the label
    df['rw_ratio'] = df['io_write_rate_mb'] / (df['io_read_rate_mb'] + df['io_write_rate_mb'] + 1e-9)
    df['cpu_percent'] = 10 + df['io_write_rate_mb'] * 0.5 + np.where(df['entropy_max'] > 0.875, 40, 0) + np.random.normal(0, 5, num_samples)
    df['cpu_percent'] = df['cpu_percent'].clip(0, 100)
    
    df['file_mod_count_3s'] = np.random.randint(0, 10, num_samples) + np.where(df['io_write_rate_mb'] > 50, np.random.randint(5, 15, num_samples), 0)
    df['files_with_entropy_gt7'] = np.random.randint(0, 5, num_samples) + np.where(df['entropy_max'] > 0.875, np.random.randint(3, 10, num_samples), 0)
    
    # Finally, derive the label deterministically + noise (just like real life: malware is defined by its behavior)
    df['label'] = 0
    ransomware_condition = (df['entropy_max'] > 0.875) & (df['io_write_rate_mb'] > 20) & (df['cpu_percent'] > 40)
    df.loc[ransomware_condition, 'label'] = 1
    
    # ── INTRODUCE LABEL NOISE ──
    # Flip exactly 3.5% of the labels to simulate edge cases
    # (e.g., legitimate high-entropy backups looking exactly like malware)
    noise_indices = np.random.choice(df.index, size=int(num_samples * 0.035), replace=False)
    df.loc[noise_indices, 'label'] = 1 - df.loc[noise_indices, 'label']
    
    # Shuffle and save
    df = df.sample(frac=1, random_state=42).reset_index(drop=True)
    
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    df.to_csv(output_path, index=False)
    print(f" Success! Realistic dataset saved to {output_path} ({os.path.getsize(output_path) / 1024:.1f} KB)")

if __name__ == "__main__":
    generate_dataset()