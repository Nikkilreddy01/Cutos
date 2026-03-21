"""Normalize all email CSVs to a unified schema:
  subject, body, label, sender_domain, has_urls, source
"""
import csv
import os
import sys
import re

csv.field_size_limit(sys.maxsize)

BASE = r"C:\CLIF\agents\Data\Latest_Dataset\11_Email"
OUT = os.path.join(BASE, "email_unified.csv")

FIELDS = ["subject", "body", "label", "sender_domain", "has_urls", "source"]

def extract_domain(sender):
    """Extract domain from sender field like 'Name <user@domain.com>'."""
    if not sender:
        return ""
    m = re.search(r'@([\w.-]+)', sender)
    return m.group(1).lower() if m else ""

def process_7col_label_before_urls(filepath, source):
    """CEAS_08, SpamAssasin: sender,receiver,date,subject,body,label,urls"""
    rows = []
    with open(filepath, "r", encoding="utf-8", errors="replace") as f:
        reader = csv.DictReader(f)
        for r in reader:
            rows.append({
                "subject": r.get("subject", ""),
                "body": r.get("body", ""),
                "label": r.get("label", ""),
                "sender_domain": extract_domain(r.get("sender", "")),
                "has_urls": r.get("urls", "0"),
                "source": source
            })
    return rows

def process_7col_urls_before_label(filepath, source):
    """Nazario, Nigerian_Fraud: sender,receiver,date,subject,body,urls,label"""
    rows = []
    with open(filepath, "r", encoding="utf-8", errors="replace") as f:
        reader = csv.DictReader(f)
        for r in reader:
            rows.append({
                "subject": r.get("subject", ""),
                "body": r.get("body", ""),
                "label": r.get("label", ""),
                "sender_domain": extract_domain(r.get("sender", "")),
                "has_urls": r.get("urls", "0"),
                "source": source
            })
    return rows

def process_3col(filepath, source):
    """Enron, Ling: subject,body,label"""
    rows = []
    with open(filepath, "r", encoding="utf-8", errors="replace") as f:
        reader = csv.DictReader(f)
        for r in reader:
            rows.append({
                "subject": r.get("subject", ""),
                "body": r.get("body", ""),
                "label": r.get("label", ""),
                "sender_domain": "",
                "has_urls": "",
                "source": source
            })
    return rows

def process_2col(filepath, source):
    """phishing_email: text_combined,label"""
    rows = []
    with open(filepath, "r", encoding="utf-8", errors="replace") as f:
        reader = csv.DictReader(f)
        for r in reader:
            text = r.get("text_combined", "")
            rows.append({
                "subject": "",
                "body": text,
                "label": r.get("label", ""),
                "sender_domain": "",
                "has_urls": "",
                "source": source
            })
    return rows

FILE_HANDLERS = [
    ("CEAS_08.csv", process_7col_label_before_urls, "CEAS"),
    ("SpamAssasin.csv", process_7col_label_before_urls, "SpamAssasin"),
    ("Nazario.csv", process_7col_urls_before_label, "Nazario"),
    ("Nigerian_Fraud.csv", process_7col_urls_before_label, "Nigerian"),
    ("Enron.csv", process_3col, "Enron"),
    ("Ling.csv", process_3col, "Ling"),
    ("phishing_email.csv", process_2col, "Phishing"),
]

total = 0
with open(OUT, "w", newline="", encoding="utf-8") as outf:
    writer = csv.DictWriter(outf, fieldnames=FIELDS)
    writer.writeheader()
    
    for fname, handler, source in FILE_HANDLERS:
        fpath = os.path.join(BASE, fname)
        print(f"Processing {fname}...", end=" ", flush=True)
        rows = handler(fpath, source)
        writer.writerows(rows)
        total += len(rows)
        print(f"{len(rows):,} rows")

size_mb = os.path.getsize(OUT) / (1024*1024)
print(f"\nTotal: {total:,} rows -> {OUT} ({size_mb:.1f} MB)")

# Label distribution per source
from collections import Counter
print("\nLabel distribution per source:")
with open(OUT, "r", encoding="utf-8", errors="replace") as f:
    reader = csv.DictReader(f)
    counts = Counter()
    for r in reader:
        counts[(r["source"], r["label"])] += 1
for (src, lbl), cnt in sorted(counts.items()):
    print(f"  {src} label={lbl}: {cnt:,}")
