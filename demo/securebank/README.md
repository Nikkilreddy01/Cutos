# CHRONTINAL SecureBank — Live Attack Demo

**A realistic vulnerable banking portal for demonstrating the full CHRONTINAL v8 SIEM pipeline catching a 7-phase cyber attack in real-time.**

---

## Architecture

```
┌──────────────────┐         ┌──────────────────┐
│  SecureBank Web  │──TCP──▶│  Vector (:9514)  │
│   Flask (:5000)  │  NDJSON │  Parse + Route   │
└──────────────────┘         └────────┬─────────┘
       ▲                              │
       │  HTTP                        ▼
┌──────┴──────────┐         ┌──────────────────┐
│ Attack Script   │         │ Redpanda (3-node)│
│  7-Phase Kill   │         │ 4 topics         │
│  Chain          │         └────────┬─────────┘
└─────────────────┘                  │
                                     ▼
                           ┌───────────────────┐
                           │ CHRONTINAL Agents│
                           │  Triage → Hunter  │
                           │  → Verifier → XAI │
                           └────────┬──────────┘
                                    │
                                    ▼
                           ┌───────────────────┐
                           │  SOC Dashboard    │
                           │  (:3001)          │
                           │  + Live Feed      │
                           │  (:5000/live-feed)│
                           └───────────────────┘
```

## Quick Start

### Step 1: Start CHRONTINAL Pipeline (already running)

The full CHRONTINAL pipeline should be running on PC1 + PC2:
- PC1: Vector, Redpanda, ClickHouse, Consumer, Dashboard
- PC2: Triage, Hunter, Verifier, XAI, LanceDB, Merkle

### Step 2: Launch SecureBank

```bash
# From CHRONTINAL root directory
docker compose -f demo/docker-compose.demo.yml up -d --build

# Verify it's running
curl http://localhost:5000/health
```

### Step 3: Open Two Browser Windows Side-by-Side

| Window | URL | Purpose |
|--------|-----|---------|
| **Left** | `http://localhost:5000` | SecureBank (victim website) |
| **Right** | `http://localhost:5000/live-feed` | CHRONTINAL Live Detection Feed |

Or use the full SOC Dashboard:
| **Right** | `http://localhost:3001` | CHRONTINAL SOC Dashboard |

### Step 4: Run the Attack

```bash
# Interactive mode (pause between phases for narration)
python demo/securebank/attack.py --interactive

# Fast mode (speed run, no delays)
python demo/securebank/attack.py --fast

# Specific phase only
python demo/securebank/attack.py --phase 2
```

---

## 7 Attack Phases

| Phase | Attack | MITRE Tactic | Technique | What CHRONTINAL Detects |
|-------|--------|-------------|-----------|-------------------|
| **1** | Directory Enumeration | TA0043 Reconnaissance | T1046, T1595 | Rapid 404 bursts, unusual path probing |
| **2** | Credential Stuffing | TA0006 Credential Access | T1110 | Auth failure spike (50+), brute force pattern |
| **3** | Stolen Credential Login | TA0001 Initial Access | T1078 | Login success after N failures (suspicious!) |
| **4** | SQL Injection | TA0001 Initial Access | T1190 | SQLi patterns in URL parameters |
| **5** | XSS (Cross-Site Scripting) | TA0002 Execution | T1059 | Script injection in profile fields |
| **6** | Path Traversal | TA0007 Discovery | T1083 | `../` patterns in document API |
| **7** | Data Exfiltration | TA0010 Exfiltration | T1041 | Bulk downloads, large transfers, structuring |

## Demo Credentials

| Username | Password | Role |
|----------|----------|------|
| `admin` | `Admin@2026!` | Admin |
| `john.doe` | `Welcome123` | User |
| `jane.smith` | `Password1!` | User |
| `mike.ops` | `Ops$ecure99` | Operator |

## API Endpoints (Attack Surfaces)

| Endpoint | Vulnerability | Attack Phase |
|----------|--------------|--------------|
| `POST /login` | Brute force | Phase 2 |
| `GET /admin` | Privilege escalation | Phase 4 |
| `GET /api/search?q=` | SQL injection | Phase 4 |
| `POST /api/profile` | XSS injection | Phase 5 |
| `GET /api/documents/<path>` | Path traversal | Phase 6 |
| `GET /api/users?per_page=200` | Bulk data leak | Phase 7 |
| `GET /api/export` | Full data export | Phase 7 |
| `POST /api/transfer` | Fraudulent transfers | Phase 7 |

## Live CHRONTINAL Detection Feed

The `/live-feed` page shows real-time triage scores from the CHRONTINAL pipeline:
- Auto-refreshes every 3 seconds
- Color-coded by severity (red = escalated, yellow = monitored, green = discarded)
- Shows MITRE ATT&CK tactics and techniques per event
- Displays LightGBM scores, actions, and pipeline stats
- Filter by action type (escalated / monitored / discarded)

## Demo Narration Script

**For Jury Presentation:**

1. **"This is SecureBank — a realistic banking portal connected to CHRONTINAL."**
   - Show the banking website (login page, dashboard)
   - Point to "CHRONTINAL Pipeline Connected" indicator

2. **"Let's see what happens when an attacker targets this bank."**
   - Open the Live Feed in the right panel
   - Run `python demo/securebank/attack.py --interactive`

3. **Phase 1: "The attacker starts with reconnaissance..."**
   - Watch 404 events appear in the feed
   - Point out CHRONTINAL scoring them as discovery attempts

4. **Phase 2: "Now they try to brute force the admin credentials..."**
   - Watch failed login events stack up
   - Point out escalation scores rising (>0.8)

5. **Phase 3: "The attacker found a valid password..."**
   - Show the suspicious "login after N failures" detection

6. **Phase 4: "Now they're probing for SQL injection..."**
   - Watch SQLi attempts get caught and scored

7. **Phase 5: "They try XSS attacks on the profile page..."**
   - Watch script injection attempts flagged

8. **Phase 6: "Directory traversal to access system files..."**
   - Watch path traversal attempts detected

9. **Phase 7: "Finally, the attacker tries to steal data..."**
   - Watch exfiltration alerts fire
   - Show the $250K suspicious transfer detection

10. **"CHRONTINAL caught every single phase of this attack in real-time."**
    - Switch to the SOC Dashboard (localhost:3001)
    - Show triage scores, hunter investigations, verifier results
    - Show XAI explanations with SHAP values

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
│  SecureBank Web App  │  JSON    │           CHRONTINAL Pipeline              │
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

| Phase | Attack                    | MITRE Tactic          | Technique | What CHRONTINAL Detects                         |
|-------|---------------------------|-----------------------|-----------|-------------------------------------------------|
| **1** | Directory enumeration     | TA0043 Reconnaissance | T1046     | Rapid 404s, port scan pattern, unusual paths    |
| **2** | Credential stuffing       | TA0006 Cred Access    | T1110     | Brute force pattern, auth failures spike        |
| **3** | Login with stolen creds   | TA0001 Initial Access | T1078     | Success after N failures, session anomaly       |
| **4** | Admin access + SQLi       | TA0004 Priv Escalation| T1548     | Privilege escalation attempt, injection pattern |
| **5** | Bulk data download        | TA0010 Exfiltration   | T1041     | Large data transfer, API abuse, unusual export  |

---

## Presenter Script (~4 minutes)

### Setup (before demo)

1. Ensure CHRONTINAL pipeline is running (both PC1 and PC2)
2. Start SecureBank: `docker compose -f docker-compose.pc1.yml up -d clif-securebank`
3. Open two browser windows side-by-side:
   - **Left**: SecureBank at `http://localhost:5000`
   - **Right**: CHRONTINAL SOC Dashboard at `http://localhost:3001`
4. Have `attack.py` ready in a terminal

### Script

**[0:00] Introduction** *(30 seconds)*
> "This is SecureBank, a typical corporate banking portal. It's generating
> real structured logs that feed into our CHRONTINAL pipeline through Vector.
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
> suspicious because CHRONTINAL correlates the successful login with the prior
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
