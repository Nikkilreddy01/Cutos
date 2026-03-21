"""
CloudTrail Self-Labeler — Option A
Labels the existing nineteenFeaturesDf.csv (1.9M rows) using Stratus Red Team
detonation logs as attack patterns.

Strategy:
- Load all 35 Stratus attack patterns (eventName + eventSource combos)
- For each CloudTrail row, check if eventName matches an attack pattern
- Distinguish between ALWAYS-SUSPICIOUS eventNames (e.g., DeleteTrail, 
  CreateAccessKey, UpdateAssumeRolePolicy) and AMBIGUOUS ones (e.g., 
  AssumeRole, DescribeInstances which are benign 99.9% of the time)
- Label: "attack" (matches specific attack pattern), "suspicious" (matches
  ambiguous eventName from attack), "normal" (everything else)
- Save to a labeled CSV for training

Output: 06_Cloud_AWS/cloudtrail_labeled.csv
"""
import csv
import json
import os
from collections import Counter

DATA_DIR = r"C:\CLIF\agents\Data\Latest_Dataset\06_Cloud_AWS"
CSV_PATH = os.path.join(DATA_DIR, "nineteenFeaturesDf.csv")
STRATUS_DIR = os.path.join(DATA_DIR, "stratus-detonation-logs")
OUTPUT_PATH = os.path.join(DATA_DIR, "cloudtrail_labeled.csv")

# ========== LOAD STRATUS ATTACK PATTERNS ==========
print("Loading Stratus Red Team attack patterns...")

# Build attack signatures: (eventName, eventSource) -> list of attack types
attack_signatures = {}   # (eventName, eventSource) -> set of attack categories
attack_eventnames = {}   # eventName -> set of attack categories

# These eventNames are ALWAYS suspicious regardless of context
ALWAYS_SUSPICIOUS = {
    "DeleteTrail", "StopLogging", "PutEventSelectors",  # defense evasion
    "DeleteFlowLogs", "DeleteResolverQueryLogConfig",    # defense evasion
    "LeaveOrganization",                                  # defense evasion
    "CreateAccessKey",                                    # persistence
    "CreateLoginProfile", "DeleteLoginProfile",           # persistence
    "UpdateLoginProfile",                                 # privesc
    "UpdateAssumeRolePolicy",                            # persistence (backdoor)
    "CreateTrustAnchor", "CreateProfile",                # persistence (rolesanywhere)
    "GetFederationToken",                                 # persistence
    "UpdateFunctionCode20150331v2",                      # persistence (lambda)
    "UpdateFunctionConfiguration20150331v2",             # persistence (lambda)
    "AddPermission20150331v2",                           # persistence (lambda)
    "BatchGetSecretValue",                               # credential access
    "GetPasswordData",                                    # credential access
    "AuthorizeSecurityGroupIngress",                     # exfiltration
    "ModifyImageAttribute",                              # exfiltration (share AMI)
    "ModifySnapshotAttribute",                           # exfiltration (share EBS)
    "ModifyDBSnapshotAttribute",                         # exfiltration (share RDS)
    "ConsoleLogin",                                       # initial access (without MFA)
    "SendSSHPublicKey",                                  # lateral movement
    "SendSerialConsoleSSHPublicKey",                     # lateral movement
    "EnableSerialConsoleAccess",                          # lateral movement
    "InvokeModel",                                        # bedrock abuse
}

# These are AMBIGUOUS — common in normal usage, only suspicious in context
AMBIGUOUS = {
    "AssumeRole", "DescribeInstances", "DescribeInstanceInformation",
    "DescribeInstanceAttribute", "DescribeParameters", "GetCallerIdentity",
    "GetSecretValue", "ListSecrets", "GetParameters",
    "SendCommand", "GetCommandInvocation", "RunInstances",
    "StartInstances", "StopInstances", "ModifyInstanceAttribute",
    "StartSession", "TerminateSession",
    "CreateUser", "AttachUserPolicy", "AttachRolePolicy", "CreateRole",
    "ListFoundationModelAgreementOffers", "GetFoundationModelAvailability",
    "CreateFoundationModelAgreement", "PutFoundationModelEntitlement",
    "PutUseCaseForModelAccess",
}

# Load all stratus patterns for stats
total_stratus_events = 0
for fname in sorted(os.listdir(STRATUS_DIR)):
    if not fname.endswith(".json"):
        continue
    attack_name = fname.replace(".json", "")
    # Extract MITRE tactic from filename
    parts = attack_name.split(".")
    tactic = parts[1] if len(parts) > 1 else "unknown"
    
    with open(os.path.join(STRATUS_DIR, fname), "r") as f:
        data = json.load(f)
    
    if not isinstance(data, list):
        continue
    
    total_stratus_events += len(data)
    for ev in data:
        en = ev.get("eventName", "")
        es = ev.get("eventSource", "")
        if en:
            key = (en, es)
            if key not in attack_signatures:
                attack_signatures[key] = set()
            attack_signatures[key].add(tactic)
            
            if en not in attack_eventnames:
                attack_eventnames[en] = set()
            attack_eventnames[en].add(tactic)

print(f"  {len(os.listdir(STRATUS_DIR))} Stratus attack files loaded")
print(f"  {total_stratus_events} total attack events")
print(f"  {len(attack_signatures)} unique (eventName, eventSource) signatures")
print(f"  {len(attack_eventnames)} unique eventNames in attacks")
print(f"  {len(ALWAYS_SUSPICIOUS)} ALWAYS suspicious eventNames")
print(f"  {len(AMBIGUOUS)} AMBIGUOUS eventNames")

# ========== LABEL CloudTrail CSV ==========
print(f"\nLabeling {CSV_PATH}...")

label_counts = Counter()
tactic_counts = Counter()
total = 0

with open(CSV_PATH, "r", encoding="utf-8", errors="replace") as fin, \
     open(OUTPUT_PATH, "w", newline="", encoding="utf-8") as fout:
    
    reader = csv.reader(fin)
    header = next(reader)
    
    # Find column indices
    event_name_idx = header.index("eventName")
    event_source_idx = header.index("eventSource")
    error_code_idx = header.index("errorCode")
    user_type_idx = header.index("userIdentitytype")
    
    writer = csv.writer(fout)
    writer.writerow(header + ["label", "attack_tactic"])
    
    for row in reader:
        total += 1
        if total % 500_000 == 0:
            print(f"  Processed {total:,} rows...")
        
        event_name = row[event_name_idx]
        event_source = row[event_source_idx]
        error_code = row[error_code_idx] if error_code_idx < len(row) else ""
        
        label = "normal"
        tactic = ""
        
        if event_name in ALWAYS_SUSPICIOUS:
            label = "attack"
            tactics = attack_eventnames.get(event_name, {"unknown"})
            tactic = "|".join(sorted(tactics))
            tactic_counts[tactic] += 1
        elif event_name in AMBIGUOUS:
            # Only label as suspicious if there's a noteworthy context signal
            # (e.g., error, unusual source, etc.)
            # For training: mark these as "suspicious" so the model learns the boundary
            label = "suspicious"
            tactics = attack_eventnames.get(event_name, set())
            tactic = "|".join(sorted(tactics)) if tactics else ""
        
        label_counts[label] += 1
        writer.writerow(row + [label, tactic])

size_mb = os.path.getsize(OUTPUT_PATH) / (1024 * 1024)
print(f"\n{'='*60}")
print(f"LABELING COMPLETE")
print(f"{'='*60}")
print(f"Total rows: {total:,}")
print(f"Output: {OUTPUT_PATH} ({size_mb:.1f} MB)")
print(f"\nLabel distribution:")
for lbl, cnt in label_counts.most_common():
    pct = cnt / total * 100
    print(f"  {lbl}: {cnt:,} ({pct:.2f}%)")
print(f"\nAttack tactic breakdown:")
for tac, cnt in tactic_counts.most_common():
    print(f"  {tac}: {cnt:,}")
