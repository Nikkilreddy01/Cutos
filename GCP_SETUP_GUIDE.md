# CLIF — GCP Cloud Deployment: Step-by-Step Setup Guide

## Overview

This guide walks through deploying the full CLIF v7 SIEM pipeline on a single Google Cloud Platform (GCP) VM. The deployment consolidates the 2-PC setup (PC1 data tier + PC2 compute tier) into one **N4D instance (12 vCPU / 32 GB RAM)** for demo/jury presentation.

**Estimated cost:** ~$4.10/day (~$123/month) | **Budget:** $300 total (~73 days)

---

## Prerequisites

- A Google account with billing enabled
- A credit card or GCP free trial ($300 credits)
- A local machine with internet access (Windows, Mac, or Linux)

---

## Part 1: Set Up GCP Console & Project

### Step 1 — Create a Google Cloud Account

1. Go to [https://console.cloud.google.com](https://console.cloud.google.com)
2. Sign in with your Google account (or create one)
3. If this is your first time, GCP offers **$300 free credits** for 90 days — accept the free trial
4. You'll be asked to add a payment method (credit/debit card) — this is required even for the free trial

### Step 2 — Create a New Project

1. In the Google Cloud Console, click the **project dropdown** (top-left, next to "Google Cloud")
2. Click **"New Project"**
3. Enter:
   - **Project name:** `clif-siem` (or any name you prefer)
   - **Organization:** Leave as default (or select your org)
   - **Location:** Leave as default
4. Click **"Create"**
5. Wait for the notification that the project is created, then **select it** from the project dropdown

### Step 3 — Enable Billing

1. Go to **Navigation Menu (☰) → Billing**
2. If prompted, link your billing account to the `clif-siem` project
3. Verify the project appears under "Projects linked to this billing account"

### Step 4 — Enable Required APIs

1. Go to **Navigation Menu (☰) → APIs & Services → Library**
2. Search for and **Enable** each of these APIs:
   - **Compute Engine API** (for creating VMs)
   - **Cloud Resource Manager API** (for project management)
3. Wait for each API to finish enabling (~30 seconds each)

### Step 5 — Install Google Cloud CLI (gcloud)

**On Windows:**
1. Download the installer: [https://cloud.google.com/sdk/docs/install#windows](https://cloud.google.com/sdk/docs/install#windows)
2. Run the installer (accept defaults)
3. After install, open a **new terminal** (PowerShell or CMD)
4. Run:
   ```powershell
   gcloud init
   ```
5. Follow the prompts:
   - Sign in with your Google account (browser opens)
   - Select the `clif-siem` project
   - Select default zone: `us-central1-a` (or press Enter for default)

**On Mac/Linux:**
```bash
# Install via curl
curl https://sdk.cloud.google.com | bash
exec -l $SHELL
gcloud init
```

### Step 6 — Verify gcloud Setup

```bash
gcloud config list
```
You should see:
```
[core]
project = clif-siem
[compute]
zone = us-central1-a
```

---

## Part 2: Deploy CLIF to GCP

### Step 7 — Clone/Copy the CLIF Repository

Make sure you have the full CLIF repo on your local machine. If you're on the lab PCs, copy it to a USB drive or use git.

```bash
cd /path/to/CLIF
ls docker-compose.gcp.yml    # Verify the GCP compose file exists
ls deploy-gcp.sh              # Verify the deploy script exists
ls .env.gcp                   # Verify the env file exists
```

### Step 8 — Run the Automated Deploy Script

The `deploy-gcp.sh` script handles everything: VM creation, Docker install, kernel tuning, firewall rules, repo upload, and service startup.

```bash
chmod +x deploy-gcp.sh
./deploy-gcp.sh
```

**What happens automatically:**

| Step | Action | Duration |
|------|--------|----------|
| 1 | Creates N4D VM (12 vCPU, 32 GB, 100 GB SSD) | ~60s |
| 2 | Installs Docker + kernel tuning via startup script | ~30s |
| 3 | Creates firewall rules for CLIF ports | ~10s |
| 4 | Uploads CLIF repo to VM via tar+scp | ~2-5 min |
| 5 | Sets external IP in `.env.gcp` | ~5s |
| 6 | Builds all Docker images (first time is slow) | ~10-15 min |
| 7 | Starts all containers | ~30s |

**Total first-time deployment: ~15-20 minutes**

### Step 9 — Verify Deployment

After the script completes, it prints the access URLs:

```
Dashboard:       http://<EXTERNAL_IP>:3001
Grafana:         http://<EXTERNAL_IP>:3002
SecureBank:      http://<EXTERNAL_IP>:5000
RP Console:      http://<EXTERNAL_IP>:8080
MinIO Console:   http://<EXTERNAL_IP>:9003
Prometheus:      http://<EXTERNAL_IP>:9090
```

Open each URL in your browser to verify.

### Step 10 — SSH into the VM (if needed)

```bash
gcloud compute ssh clif-demo --zone=us-central1-a
```

Once on the VM:
```bash
cd /opt/clif

# Check all containers
docker compose -f docker-compose.gcp.yml ps

# View logs
docker compose -f docker-compose.gcp.yml logs -f

# Check specific service
docker compose -f docker-compose.gcp.yml logs clif-clickhouse01
docker compose -f docker-compose.gcp.yml logs clif-redpanda01

# Restart a service
docker compose -f docker-compose.gcp.yml restart clif-dashboard
```

---

## Part 3: GCP Console — Monitoring & Management

### Viewing Your VM in GCP Console

1. Go to [https://console.cloud.google.com](https://console.cloud.google.com)
2. Navigate to **Navigation Menu (☰) → Compute Engine → VM Instances**
3. You'll see `clif-demo` listed with:
   - **Status:** Running (green check)
   - **Zone:** us-central1-a
   - **Machine type:** n4d-standard-12
   - **Internal IP:** (private)
   - **External IP:** (public — use this for browser access)

### Monitoring VM Resources

1. Click on `clif-demo` VM name
2. Go to the **"Monitoring"** tab
3. View real-time graphs for:
   - **CPU utilization** — should be ~30-50% at idle, spikes during ingestion
   - **Memory usage** — should be ~18-22 GB of 32 GB
   - **Disk I/O** — write peaks during ClickHouse ingestion
   - **Network traffic** — inbound syslog traffic on port 1514

### Viewing Firewall Rules

1. Navigate to **VPC Network → Firewall**
2. You'll see `allow-clif-demo` rule with the open ports:
   - TCP: 3001, 3002, 5000, 1514, 8080, 9003, 19092, 18082, 9090, 8123
   - Source: 0.0.0.0/0 (all IPs — restrict in production)

### Viewing Disks

1. Navigate to **Compute Engine → Disks**
2. You'll see the 100 GB pd-ssd attached to `clif-demo`
3. ClickHouse data grows at ~12 MB per 100K events

### Setting Up Budget Alerts

1. Navigate to **Billing → Budgets & alerts**
2. Click **"Create Budget"**
3. Configure:
   - **Name:** `clif-demo-budget`
   - **Projects:** Select `clif-siem`
   - **Amount:** $300 (or your total budget)
   - **Thresholds:** 25%, 50%, 75%, 90%, 100%
4. Add email notifications so you get warned before running out

---

## Part 4: Sending Logs to GCP CLIF

### From SecureBank (Built-in Demo)

SecureBank is included and generates attack traffic automatically:
1. Open `http://<EXTERNAL_IP>:5000`
2. Browse around — every page view generates syslog events
3. Try the login page with `admin/password` to trigger auth events
4. SQL injection attempts (`' OR 1=1--`) trigger triage escalations

### From External Syslog Sources

Point any syslog source at the VM:
```
# Syslog TCP (RFC 5424/3164)
<EXTERNAL_IP>:1514

# HTTP JSON ingest
http://<EXTERNAL_IP>:8687

# TCP NDJSON
<EXTERNAL_IP>:9514
```

### Running the EPS Benchmark

SSH into the VM and run:
```bash
cd /opt/clif
python3 run_sysmon_eps_demo.py --target localhost --port 9514 --eps 1000 --duration 60
```

---

## Part 5: Managing the Deployment

### Stop CLIF (Keep VM Running)

```bash
gcloud compute ssh clif-demo --zone=us-central1-a --command="
    cd /opt/clif
    docker compose -f docker-compose.gcp.yml down
"
```

### Stop the VM (Save Costs — ~$0 when stopped)

```bash
gcloud compute instances stop clif-demo --zone=us-central1-a
```

### Restart the VM

```bash
gcloud compute instances start clif-demo --zone=us-central1-a
# Wait 30s for Docker to start, then:
gcloud compute ssh clif-demo --zone=us-central1-a --command="
    cd /opt/clif
    docker compose -f docker-compose.gcp.yml --env-file .env.gcp up -d
"
```

### Re-deploy After Code Changes

```bash
./deploy-gcp.sh --deploy    # Skips VM creation, re-uploads and rebuilds
```

### Tear Down Everything (Delete VM)

```bash
./deploy-gcp.sh --teardown
```

This deletes the VM and firewall rule. **All data is lost.**

---

## Part 6: Troubleshooting

| Issue | Solution |
|-------|----------|
| `gcloud: command not found` | Re-open terminal after installing gcloud CLI |
| VM creation fails with quota error | Request quota increase: Compute Engine → Quotas → N4D CPUs |
| SSH connection refused | Wait 60s after VM creation for startup script to finish |
| Containers not starting | SSH in, run `docker compose -f docker-compose.gcp.yml logs` |
| Dashboard shows no data | Check ClickHouse: `docker exec clif-clickhouse01 clickhouse-client -u clif_admin --password 'Cl1f_Ch@ngeM3_2026!' -q "SELECT count() FROM clif_logs.events_local"` |
| Redpanda unhealthy | Check: `docker exec clif-redpanda01 rpk cluster status` |
| High CPU usage | Check with `docker stats` — Redpanda uses `--overprovisioned` for idle backoff |
| Out of disk | Check: `df -h` — expand disk if needed via GCP Console |
| Can't access dashboard | Verify firewall rule: `gcloud compute firewall-rules describe allow-clif-demo` |
| Build fails (OOM) | Add swap: `sudo fallocate -l 4G /swapfile && sudo mkswap /swapfile && sudo swapon /swapfile` |

---

## Quick Reference

| Component | URL | Credentials |
|-----------|-----|-------------|
| **CLIF Dashboard** | `http://<IP>:3001` | — |
| **Grafana** | `http://<IP>:3002` | admin / Cl1f_Gr@f_2026! |
| **SecureBank** | `http://<IP>:5000` | — |
| **Redpanda Console** | `http://<IP>:8080` | — |
| **MinIO Console** | `http://<IP>:9003` | clif_minio_admin / Cl1f_M1n10_2026! |
| **Prometheus** | `http://<IP>:9090` | — |
| **ClickHouse HTTP** | `http://<IP>:8123` | clif_admin / Cl1f_Ch@ngeM3_2026! |

| Command | Purpose |
|---------|---------|
| `./deploy-gcp.sh` | Full deploy (create VM + start) |
| `./deploy-gcp.sh --deploy` | Re-deploy to existing VM |
| `./deploy-gcp.sh --teardown` | Delete VM and firewall |
| `gcloud compute ssh clif-demo --zone=us-central1-a` | SSH into VM |
| `gcloud compute instances stop clif-demo --zone=us-central1-a` | Stop VM (save $) |
| `gcloud compute instances start clif-demo --zone=us-central1-a` | Start VM |
