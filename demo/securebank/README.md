# CLIF SecureBank — Live Attack Demo

**A realistic vulnerable banking portal for demonstrating the full CLIF SIEM pipeline catching a multi-stage cyber attack in real-time.**

---

## Quick Start

### Option A: Run with Docker (recommended — integrated with CLIF)

```bash
# From the CLIF root directory
docker compose -f docker-compose.pc1.yml up -d clif-securebank

# Verify
curl http://localhost:5000/health
```

### Option B: Run Standalone (for development/testing)

```bash
cd demo/securebank
pip install -r requirements.txt

# Set Vector target (default: localhost:9514)
set VECTOR_HOST=localhost
set VECTOR_PORT=9514

python app.py
```

### Run the Attack

```bash
# Full 5-phase attack (recommended for demo)
python demo/securebank/attack.py --interactive

# Fast mode (no delays)
python demo/securebank/attack.py --fast

# Specific phase only
python demo/securebank/attack.py --phase 2

# Against Docker target
python demo/securebank/attack.py --target http://localhost:5000
```

---

## Architecture

```
┌──────────────────────┐          ┌──────────────────────────────────────────┐
│  SecureBank Web App  │  JSON    │            CLIF Pipeline                 │
│  (Flask :5000)       ├─────────►│  Vector :9514 → Redpanda → ClickHouse   │
│                      │  TCP     │      ↓                                   │
│  Login, Admin, API   │          │  Triage (ML) → Hunter → Verifier → XAI  │
└──────────────────────┘          │      ↓                                   │
                                  │  SOC Dashboard :3001 (shows it all)      │
┌──────────────────────┐          └──────────────────────────────────────────┘
│  Attack Script       │  HTTP
│  (Python)            ├─────────► SecureBank :5000
│  5-phase intrusion   │
└──────────────────────┘
```

---

## Demo Credentials

| Username    | Password      | Role     |
|-------------|---------------|----------|
| `admin`     | `Admin@2026!` | Admin    |
| `john.doe`  | `Welcome123`  | User     |
| `jane.smith`| `Password1!`  | User     |
| `mike.ops`  | `Ops$ecure99` | Operator |

---

## Attack Phases & MITRE ATT&CK Mapping

| Phase | Attack                    | MITRE Tactic          | Technique | What CLIF Detects                              |
|-------|---------------------------|-----------------------|-----------|-------------------------------------------------|
| **1** | Directory enumeration     | TA0043 Reconnaissance | T1046     | Rapid 404s, port scan pattern, unusual paths    |
| **2** | Credential stuffing       | TA0006 Cred Access    | T1110     | Brute force pattern, auth failures spike        |
| **3** | Login with stolen creds   | TA0001 Initial Access | T1078     | Success after N failures, session anomaly       |
| **4** | Admin access + SQLi       | TA0004 Priv Escalation| T1548     | Privilege escalation attempt, injection pattern |
| **5** | Bulk data download        | TA0010 Exfiltration   | T1041     | Large data transfer, API abuse, unusual export  |

---

## Presenter Script (~4 minutes)

### Setup (before demo)

1. Ensure CLIF pipeline is running (both PC1 and PC2)
2. Start SecureBank: `docker compose -f docker-compose.pc1.yml up -d clif-securebank`
3. Open two browser windows side-by-side:
   - **Left**: SecureBank at `http://localhost:5000`
   - **Right**: CLIF SOC Dashboard at `http://localhost:3001`
4. Have `attack.py` ready in a terminal

### Script

**[0:00] Introduction** *(30 seconds)*
> "This is SecureBank, a typical corporate banking portal. It's generating
> real structured logs that feed into our CLIF pipeline through Vector.
> On the right, you can see our SOC dashboard — everything is calm, green,
> normal traffic. Now let's see what happens when an attacker targets this
> application."

**[0:30] Start Attack** *(run in terminal)*
```bash
python demo/securebank/attack.py --interactive
```

**[0:30–1:00] Phase 1: Recon** *(30 seconds)*
> "The attacker starts with reconnaissance — probing for exposed endpoints,
> admin panels, config files. Watch the Live Feed page on the dashboard...
> you can see these 404 errors and discovery events appearing in real-time."

*Press Enter to continue to Phase 2*

**[1:00–1:30] Phase 2: Brute Force** *(30 seconds)*
> "Now credential stuffing begins — dozens of failed login attempts.
> Look at the Alerts page — the triage agent has scored these events above
> 0.90 and escalated them. The event rate chart is spiking."

*Press Enter to continue to Phase 3*

**[1:30–2:00] Phase 3: Initial Access** *(30 seconds)*
> "The attacker found valid credentials and logged in. This is especially
> suspicious because CLIF correlates the successful login with the prior
> brute force pattern — kill-chain velocity is detected."

*Press Enter to continue to Phase 4*

**[2:00–2:30] Phase 4: Privilege Escalation** *(30 seconds)*
> "Now the attacker tries to access the admin panel and launches SQL
> injection probes. The Hunter agent is now investigating — it found
> Sigma rule matches, SPC anomalies, and mapped this to MITRE ATT&CK
> tactics."

*Press Enter to continue to Phase 5*

**[2:30–3:00] Phase 5: Exfiltration** *(30 seconds)*
> "Finally, the attacker downloads the entire customer database and
> initiates a $250,000 wire transfer to an offshore account. The
> Verifier agent has now produced a verdict: TRUE POSITIVE, Priority P1."

**[3:00–4:00] Show Results** *(60 seconds)*
> Walk through these dashboard pages:
> 1. **Alerts** — Show the severity summary, all the flagged events
> 2. **Investigations** — Show the Hunter investigation with findings
> 3. **Explainability** — Show the SHAP waterfall chart explaining WHY
> 4. **Attack Graph** — Show the visual kill-chain
> 5. **Evidence** — Show the Merkle evidence chain (forensic integrity)
>
> "Every phase was caught autonomously — no human rules needed. The
> AI pipeline triaged, investigated, verified, and explained the entire
> attack with forensic-grade evidence."

---

## Log Format Examples

### Security Event (auth failure → Vector classifies as `security`)
```json
{
  "timestamp": "2026-03-16T10:30:00.000Z",
  "hostname": "securebank-web01",
  "source": "securebank",
  "level": "ERROR",
  "severity": 3,
  "category": "auth",
  "message": "Authentication failure: invalid user or password for user='admin' from ip=192.168.1.105 — failed password — login failed",
  "user_id": "admin",
  "ip_address": "192.168.1.105"
}
```

### Network Event (large data transfer)
```json
{
  "timestamp": "2026-03-16T10:35:00.000Z",
  "hostname": "securebank-web01",
  "src_ip": "10.0.1.50",
  "dst_ip": "192.168.1.105",
  "dst_port": 443,
  "protocol": "TCP",
  "bytes_sent": 40000,
  "bytes_received": 64,
  "message": "Large outbound data transfer: 40000 bytes — unusual transfer"
}
```

### Exfiltration Event (severity 4 → escalated by Triage)
```json
{
  "timestamp": "2026-03-16T10:36:00.000Z",
  "hostname": "securebank-web01",
  "source": "securebank",
  "level": "CRITICAL",
  "severity": 4,
  "message": "Exfiltration attempt: user=admin requested 200 customer records — data leak — unusual transfer — large upload",
  "user_id": "admin",
  "ip_address": "192.168.1.105"
}
```

---

## How Vector Classifies These Logs

The SecureBank logs contain **trigger keywords** that Vector's VRL `mega_transform` matches:

| Keyword in Log Message                  | Vector Classification | Severity |
|-----------------------------------------|----------------------|----------|
| `failed password`, `login failed`       | security / auth      | 3        |
| `brute force`, `account locked`         | security / auth      | 4        |
| `session opened`, `login successful`    | security / auth      | 1        |
| `exfiltration`, `data leak`, `unusual transfer` | security / exfiltration | 4  |
| `privilege escalation`, `access denied` | security / priv-esc  | 3        |
| `port scan`                             | security / network   | 3        |
| Fields `src_ip`, `dst_ip`, `dst_port`   | network event        | 0        |

---

## Troubleshooting

### Logs not appearing in dashboard
```bash
# Check Vector is receiving logs
docker logs clif-vector --tail 20

# Test TCP connection to Vector
python -c "import socket; s=socket.socket(); s.connect(('localhost',9514)); s.send(b'{\"message\":\"test\"}\n'); s.close(); print('OK')"

# Check Redpanda topics for new messages
rpk topic consume security-events --brokers localhost:17092 -n 5
```

### SecureBank not starting
```bash
docker logs clif-securebank --tail 30
curl http://localhost:5000/health
```

### Attack script can't connect
```bash
# If running attack from host against Docker:
python demo/securebank/attack.py --target http://localhost:5000

# If running both in Docker, use container name:
python demo/securebank/attack.py --target http://clif-securebank:5000
```
