"""Parse CSIC Burp Suite XML files into a structured CSV."""
import xml.etree.ElementTree as ET
import csv
import base64
import os

BASE = r"C:\CLIF\agents\Data\Latest_Dataset\08_Web_Server"
OUT = os.path.join(BASE, "csic_parsed.csv")

FIELDS = ["time", "url", "host", "host_ip", "port", "protocol",
           "method", "path", "extension", "status", "responselength",
           "mimetype", "request_length", "has_body", "label"]

def parse_file(filepath, label):
    rows = []
    tree = ET.parse(filepath)
    root = tree.getroot()
    for item in root:
        row = {}
        for child in item:
            tag = child.tag
            text = child.text or ""
            if tag == "host":
                row["host"] = text
                row["host_ip"] = child.attrib.get("ip", "")
            elif tag == "request":
                is_b64 = child.attrib.get("base64", "false") == "true"
                if is_b64 and text:
                    try:
                        decoded = base64.b64decode(text).decode("utf-8", errors="replace")
                    except Exception:
                        decoded = text
                else:
                    decoded = text
                row["request_length"] = len(decoded)
                row["has_body"] = 1 if ("\r\n\r\n" in decoded and decoded.split("\r\n\r\n", 1)[1].strip()) else 0
            elif tag == "response":
                pass  # skip large response body
            elif tag == "comment":
                pass
            else:
                row[tag] = text.strip()
        row["label"] = label
        rows.append(row)
    return rows

print("Parsing csic_good_request.log (benign)...")
good = parse_file(os.path.join(BASE, "csic_good_request.log"), 0)
print(f"  Parsed {len(good)} benign items")

print("Parsing csic_bad_request.log (attack)...")
bad = parse_file(os.path.join(BASE, "csic_bad_request.log"), 1)
print(f"  Parsed {len(bad)} attack items")

all_rows = good + bad
print(f"Total: {len(all_rows)} rows")

with open(OUT, "w", newline="", encoding="utf-8") as f:
    writer = csv.DictWriter(f, fieldnames=FIELDS)
    writer.writeheader()
    writer.writerows(all_rows)

size_mb = os.path.getsize(OUT) / (1024 * 1024)
print(f"Written to {OUT} ({size_mb:.1f} MB)")
