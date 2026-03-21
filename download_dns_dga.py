"""
Download DNS DGA detection dataset from HuggingFace: harpomaxx/dga-detection
Saves to 05_DNS/ directory as a clean CSV for training.
"""
from datasets import load_dataset
import csv
import os

OUTPUT_DIR = r"C:\CLIF\agents\Data\Latest_Dataset\05_DNS"
OUTPUT_FILE = os.path.join(OUTPUT_DIR, "dga_detection.csv")

print("Downloading harpomaxx/dga-detection from HuggingFace...")
ds = load_dataset("harpomaxx/dga-detection")

print(f"\nDataset info:")
print(f"  Splits: {list(ds.keys())}")
for split_name, split_data in ds.items():
    print(f"  {split_name}: {len(split_data)} rows, columns: {split_data.column_names}")

# Combine all splits into one file for training
print(f"\nWriting to {OUTPUT_FILE}...")
total_rows = 0
columns = None
with open(OUTPUT_FILE, "w", newline="", encoding="utf-8") as f:
    writer = None
    for split_name, split_data in ds.items():
        if writer is None:
            columns = split_data.column_names
            writer = csv.DictWriter(f, fieldnames=columns)
            writer.writeheader()
        for row in split_data:
            writer.writerow(row)
            total_rows += 1

size_mb = os.path.getsize(OUTPUT_FILE) / (1024 * 1024)
print(f"\nDone. Written {total_rows:,} rows to {OUTPUT_FILE} ({size_mb:.1f} MB)")
print(f"Columns: {columns}")

# Quick stats
print("\nSample rows:")
for split_name, split_data in ds.items():
    print(f"\n  [{split_name}] first 3:")
    for i in range(min(3, len(split_data))):
        print(f"    {split_data[i]}")
    break

# Label distribution
print("\nLabel distribution:")
for split_name, split_data in ds.items():
    if "label" in split_data.column_names:
        labels = split_data["label"]
        from collections import Counter
        dist = Counter(labels)
        print(f"  [{split_name}]:")
        for lbl, cnt in sorted(dist.items()):
            print(f"    {lbl}: {cnt:,}")
    elif "class" in split_data.column_names:
        labels = split_data["class"]
        from collections import Counter
        dist = Counter(labels)
        print(f"  [{split_name}]:")
        for lbl, cnt in sorted(dist.items()):
            print(f"    {lbl}: {cnt:,}")
