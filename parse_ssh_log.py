"""Parse SSH.log (syslog format) into structured CSV."""
import re
import csv
import os

BASE = r"C:\CLIF\agents\Data\Latest_Dataset\01_Syslog"
INFILE = os.path.join(BASE, "SSH.log")
OUT = os.path.join(BASE, "ssh_parsed.csv")

FIELDS = ["timestamp", "hostname", "service", "pid", "event_type",
          "username", "source_ip", "port", "message"]

# Syslog prefix: "Dec 10 06:55:46 LabSZ sshd[24200]: <message>"
SYSLOG_RE = re.compile(
    r'^(\w+\s+\d+\s+\d+:\d+:\d+)\s+'  # timestamp
    r'(\S+)\s+'                         # hostname
    r'(\w+)\[(\d+)\]:\s+'              # service[pid]
    r'(.+)$'                            # message
)

# Event-specific patterns
FAILED_INVALID = re.compile(r'Failed password for invalid user (\S+) from (\S+) port (\d+)')
FAILED_VALID = re.compile(r'Failed password for (\S+) from (\S+) port (\d+)')
ACCEPTED = re.compile(r'Accepted password for (\S+) from (\S+) port (\d+)')
INVALID_USER = re.compile(r'Invalid user (\S+) from (\S+)')
BREAK_IN = re.compile(r'reverse mapping.*\[(\S+)\].*POSSIBLE BREAK-IN')
CONN_CLOSED = re.compile(r'Connection closed by (\S+)')
DISCONNECT = re.compile(r'Received disconnect from (\S+)')
PAM_FAILURE = re.compile(r'pam_unix.*authentication failure.*rhost=(\S+)')
SESSION_OPEN = re.compile(r'pam_unix.*session opened for user (\S+)')
SESSION_CLOSE = re.compile(r'pam_unix.*session closed for user (\S+)')

def classify(msg):
    """Return (event_type, username, source_ip, port) from message."""
    m = FAILED_INVALID.search(msg)
    if m:
        return "failed_login_invalid_user", m.group(1), m.group(2), m.group(3)
    
    m = ACCEPTED.search(msg)
    if m:
        return "accepted_password", m.group(1), m.group(2), m.group(3)
    
    m = FAILED_VALID.search(msg)
    if m:
        return "failed_login", m.group(1), m.group(2), m.group(3)
    
    m = INVALID_USER.search(msg)
    if m:
        return "invalid_user", m.group(1), m.group(2), ""
    
    m = BREAK_IN.search(msg)
    if m:
        return "break_in_attempt", "", m.group(1), ""
    
    m = CONN_CLOSED.search(msg)
    if m:
        return "connection_closed", "", m.group(1), ""
    
    m = DISCONNECT.search(msg)
    if m:
        return "disconnect", "", m.group(1), ""
    
    m = PAM_FAILURE.search(msg)
    if m:
        return "pam_auth_failure", "", m.group(1), ""
    
    m = SESSION_OPEN.search(msg)
    if m:
        return "session_opened", m.group(1), "", ""
    
    m = SESSION_CLOSE.search(msg)
    if m:
        return "session_closed", m.group(1), "", ""
    
    return "other", "", "", ""

parsed = 0
unparsed = 0
with open(INFILE, "r", encoding="utf-8", errors="replace") as inf, \
     open(OUT, "w", newline="", encoding="utf-8") as outf:
    writer = csv.DictWriter(outf, fieldnames=FIELDS)
    writer.writeheader()
    
    for line in inf:
        line = line.strip()
        if not line:
            continue
        m = SYSLOG_RE.match(line)
        if not m:
            unparsed += 1
            continue
        
        timestamp, hostname, service, pid, msg = m.groups()
        event_type, username, source_ip, port = classify(msg)
        
        writer.writerow({
            "timestamp": timestamp,
            "hostname": hostname,
            "service": service,
            "pid": pid,
            "event_type": event_type,
            "username": username,
            "source_ip": source_ip,
            "port": port,
            "message": msg[:200]
        })
        parsed += 1

size_mb = os.path.getsize(OUT) / (1024*1024)
print(f"Parsed: {parsed:,} lines, Unparsed: {unparsed:,}")
print(f"Output: {OUT} ({size_mb:.1f} MB)")

# Event type distribution
from collections import Counter
with open(OUT, "r", encoding="utf-8") as f:
    reader = csv.DictReader(f)
    types = Counter(r["event_type"] for r in reader)
print("\nEvent types:")
for t, c in types.most_common():
    print(f"  {t}: {c:,}")
