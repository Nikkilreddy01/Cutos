# CLIF — GCP 2-Node Deployment Guide

## Architecture

```
┌──────────────────────────────┐     VPC Internal      ┌──────────────────────────────┐
│  GCP Node 1 (Data Tier)     │    Network (10.x)     │  GCP Node 2 (Compute Tier)   │
│  N1-custom-14-24576          │◄──────────────────────►│  N1-custom-12-20480          │
│  14 vCPU / 24 GB RAM        │                        │  12 vCPU / 20 GB RAM         │
│  100 GB pd-ssd               │                        │  80 GB pd-ssd                │
│                              │                        │                              │
│  ┌─ Redpanda ×3 ──────────┐ │ Kafka:17092,29900,39092│  ┌─ Triage Agent ×4 ───────┐ │
│  │  RF=3, 12 partitions   │◄├───────────────────────►│  │  LightGBM ONNX v8.3     │ │
│  └─────────────────────────┘ │                        │  └──────────────────────────┘ │
│  ┌─ ClickHouse ×2 + Keeper┐ │ CH:8123,9000          │  ┌─ Hunter Agent ×2 ────────┐ │
│  │  Replicated MergeTree   │◄├───────────────────────►│  │  Sigma+CatBoost+SPC     │ │
│  └─────────────────────────┘ │                        │  └──────────────────────────┘ │
│  ┌─ Vector ────────────────┐ │                        │  ┌─ Verifier Agent ×2 ─────┐ │
│  │  Syslog/HTTP → Redpanda │ │                        │  │  HMAC + Evidence Chain   │ │
│  └─────────────────────────┘ │                        │  └──────────────────────────┘ │
│  ┌─ Consumer ×2 ──────────┐ │                        │  ┌─ XAI + Merkle + LanceDB ┐ │
│  │  Redpanda → ClickHouse  │ │                        │  │  SHAP + Vector Search    │ │
│  └─────────────────────────┘ │                        │  └──────────────────────────┘ │
│  ┌─ Dashboard (3001) ─────┐ │                        │  ┌─ Monitoring ─────────────┐ │
│  │  Next.js SIEM Frontend  │ │                        │  │  Prometheus + Grafana    │ │
│  └─────────────────────────┘ │                        │  └──────────────────────────┘ │
│  ┌─ SecureBank (5000) ────┐ │                        │  ┌─ Redpanda Console (8080) ┐ │
│  │  Demo vulnerable app    │ │                        │  │  Kafka topic browser     │ │
│  └─────────────────────────┘ │                        │  └──────────────────────────┘ │
│  ┌─ MinIO (9002/9003) ────┐ │                        │                              │
│  │  S3-compatible storage  │ │                        │                              │
│  └─────────────────────────┘ │                        │                              │
└──────────────────────────────┘                        └──────────────────────────────┘
```

## Resource Budget

### Node 1 — Data Tier (14 vCPU / 24 GB RAM)
| Service | CPU Limit | RAM Limit | CPU Res | RAM Res |
|---------|-----------|-----------|---------|--------|
| Vector | 3.0 | 1G | 1.5 | 512M |
| ClickHouse Keeper | 1.0 | 1G | 0.25 | 512M |
| ClickHouse 01 | 2.0 | 4G | 0.75 | 1G |
| ClickHouse 02 | 1.5 | 3G | 0.5 | 512M |
| Redpanda 01 | 2.0 | 3.5G | 1.0 | 2G |
| Redpanda 02 | 2.0 | 3.5G | 1.0 | 2G |
| Redpanda 03 | 2.0 | 3.5G | 1.0 | 2G |
| Consumer 01 | 2.0 | 2G | 1.0 | 512M |
| Consumer 02 | 2.0 | 2G | 1.0 | 512M |
| Dashboard | 0.5 | 512M | 0.2 | 128M |
| SecureBank | 0.25 | 256M | 0.1 | 64M |
| MinIO | 0.25 | 256M | 0.1 | 128M |
| **TOTAL** | **~18.5** | **~24.5G** | **~8.4** | **~9.9G** |

> CPU limits mirror PC1 exactly (burst-oversubscribed — 18.5 limits on 14 vCPU). Reservations total 8.4 / 14 vCPU. RAM limits ~24.5G vs 24 GB available — tight but services rarely all peak together.

### Node 2 — Compute Tier (12 vCPU / 20 GB RAM)
| Service | CPU Limit | RAM Limit | CPU Res | RAM Res |
|---------|-----------|-----------|---------|---------|
| Triage Agent ×4 | 6.0 | 10G | 2.0 | 4G |
| Hunter Agent 01 | 1.75 | 2G | 0.5 | 512M |
| Hunter Agent 02 | 1.0 | 1.5G | 0.25 | 256M |
| Verifier Agent 01 | 3.0 | 2G | 0.5 | 512M |
| Verifier Agent 02 | 2.0 | 1.5G | 0.25 | 256M |
| XAI Service | 0.5 | 512M | 0.1 | 128M |
| Merkle | 0.5 | 256M | 0.1 | 128M |
| LanceDB | 2.0 | 2G | 0.5 | 768M |
| Redpanda Console | 0.25 | 256M | — | — |
| Alertmanager | 0.25 | 128M | 0.05 | 64M |
| Prometheus | 0.5 | 512M | 0.1 | 256M |
| Grafana | 0.25 | 256M | 0.1 | 128M |
| **TOTAL** | **~18.0** | **~20.9G** | **~4.45** | **~7.0G** |

> Note: Similarly, CPU limits oversubscribe slightly but reservations are well within 12 vCPU. ML agents are bursty — they only peak during inference windows.

## Prerequisites

1. **gcloud CLI** installed and authenticated
2. **GCP project** selected: `gcloud config set project <PROJECT_ID>`
3. **Billing** account linked (Free Trial $300 or billing enabled)

## Quick Start

### One-Command Deploy
```bash
chmod +x deploy-gcp-2node.sh
./deploy-gcp-2node.sh
```

This will:
1. Create 2× N1-custom VMs (Node1: 14 vCPU/24GB, Node2: 12 vCPU/20GB) with pd-ssd
2. Install Docker + Docker Compose on both
3. Apply kernel tuning (vm.max_map_count, ulimits)
4. Create firewall rules (internal VPC + external browser ports)
5. Upload CLIF codebase to both nodes
6. Configure VPC internal IPs in `.env.gcp-2node`
7. Build and start Node1 (data tier first)
8. Build and start Node2 (compute tier connects to Node1)

### Other Commands
```bash
# Redeploy to existing VMs (after code changes)
./deploy-gcp-2node.sh --deploy

# Redeploy only one node
./deploy-gcp-2node.sh --deploy-node1
./deploy-gcp-2node.sh --deploy-node2

# Check VM status and IPs
./deploy-gcp-2node.sh --status

# Delete everything
./deploy-gcp-2node.sh --teardown
```

## Manual Deployment (Step by Step)

### 1. Create VMs
```bash
ZONE=us-central1-a

# Node1 — Data Tier (100GB for Redpanda + ClickHouse data)
gcloud compute instances create clif-node1 \
    --zone=$ZONE \
    --machine-type=n1-custom-14-24576 \
    --boot-disk-size=100GB \
    --boot-disk-type=pd-ssd \
    --image-family=ubuntu-2404-lts-amd64 \
    --image-project=ubuntu-os-cloud \
    --tags=clif-cluster

# Node2 — Compute Tier (80GB for ML models + LanceDB vectors)
gcloud compute instances create clif-node2 \
    --zone=$ZONE \
    --machine-type=n1-custom-12-20480 \
    --boot-disk-size=80GB \
    --boot-disk-type=pd-ssd \
    --image-family=ubuntu-2404-lts-amd64 \
    --image-project=ubuntu-os-cloud \
    --tags=clif-cluster
```

### 2. Configure Firewall
```bash
# Internal: full access between CLIF nodes
gcloud compute firewall-rules create allow-clif-internal \
    --allow=tcp,udp,icmp \
    --source-tags=clif-cluster \
    --target-tags=clif-cluster

# External: browser access only
gcloud compute firewall-rules create allow-clif-external \
    --allow=tcp:3001,tcp:3002,tcp:5000,tcp:1514,tcp:8080,tcp:9003,tcp:9090,tcp:8123 \
    --target-tags=clif-cluster \
    --source-ranges=0.0.0.0/0
```

### 3. Install Docker (on both nodes)
```bash
gcloud compute ssh clif-node1 --zone=$ZONE --command="
    curl -fsSL https://get.docker.com | sudo sh
    sudo usermod -aG docker \$(whoami)
    sudo sysctl -w vm.max_map_count=262144
    echo 'vm.max_map_count=262144' | sudo tee -a /etc/sysctl.conf
"
# Repeat for clif-node2
```

### 4. Upload and Configure
```bash
# Get internal IPs
NODE1_INT=$(gcloud compute instances describe clif-node1 --zone=$ZONE --format='get(networkInterfaces[0].networkIP)')
NODE2_INT=$(gcloud compute instances describe clif-node2 --zone=$ZONE --format='get(networkInterfaces[0].networkIP)')

# Upload CLIF to both
tar czf /tmp/clif.tar.gz --exclude='.git' --exclude='node_modules' --exclude='agents/Data' .
gcloud compute scp /tmp/clif.tar.gz clif-node1:/tmp/ --zone=$ZONE
gcloud compute scp /tmp/clif.tar.gz clif-node2:/tmp/ --zone=$ZONE

# Extract on both
for node in clif-node1 clif-node2; do
    gcloud compute ssh $node --zone=$ZONE --command="
        sudo mkdir -p /opt/clif
        sudo tar xzf /tmp/clif.tar.gz -C /opt/clif
        sudo chown -R \$(whoami):\$(whoami) /opt/clif
    "
done

# Set IPs in .env.gcp-2node on both nodes
for node in clif-node1 clif-node2; do
    gcloud compute ssh $node --zone=$ZONE --command="
        cd /opt/clif
        sed -i 's/^NODE1_INTERNAL_IP=.*/NODE1_INTERNAL_IP=${NODE1_INT}/' .env.gcp-2node
        sed -i 's/^NODE2_INTERNAL_IP=.*/NODE2_INTERNAL_IP=${NODE2_INT}/' .env.gcp-2node
    "
done
```

### 5. Start Services
```bash
# Node1 first (data tier)
gcloud compute ssh clif-node1 --zone=$ZONE --command="
    cd /opt/clif
    docker compose -f docker-compose.gcp-node1.yml --env-file .env.gcp-2node build --parallel
    docker compose -f docker-compose.gcp-node1.yml --env-file .env.gcp-2node up -d
"

# Wait 30s for Redpanda + ClickHouse to stabilise
sleep 30

# Node2 (compute tier connects to Node1)
gcloud compute ssh clif-node2 --zone=$ZONE --command="
    cd /opt/clif
    docker compose -f docker-compose.gcp-node2.yml --env-file .env.gcp-2node build --parallel
    docker compose -f docker-compose.gcp-node2.yml --env-file .env.gcp-2node up -d
"
```

## Accessing Services

| Service | URL | Node |
|---------|-----|------|
| Dashboard | `http://<NODE1_EXT>:3001` | Node1 |
| SecureBank | `http://<NODE1_EXT>:5000` | Node1 |
| MinIO Console | `http://<NODE1_EXT>:9003` | Node1 |
| ClickHouse HTTP | `http://<NODE1_EXT>:8123` | Node1 |
| Vector Syslog | `<NODE1_EXT>:1514` | Node1 |
| Grafana | `http://<NODE2_EXT>:3002` | Node2 |
| Prometheus | `http://<NODE2_EXT>:9090` | Node2 |
| RP Console | `http://<NODE2_EXT>:8080` | Node2 |

## Cost Estimate

| Resource | Unit Cost | Quantity | Monthly |
|----------|-----------|----------|---------|
| N1-custom-14-24576 (Node1) | ~$320/mo | 1 | ~$320 |
| N1-custom-12-20480 (Node2) | ~$274/mo | 1 | ~$274 |
| pd-ssd 100GB | ~$17.00/mo | 1 | $17.00 |
| pd-ssd 80GB | ~$13.60/mo | 1 | $13.60 |
| Network egress | ~$0 (internal) | — | ~$0 |
| **Total** | | | **~$625/mo (~$20.80/day)** |

> With $300 free trial: ~14 days of runtime. For a demo/jury presentation, spin up for the day and teardown after — ~$21/day.

## Troubleshooting

### Check service status
```bash
# Node1
gcloud compute ssh clif-node1 --zone=us-central1-a --command="
    cd /opt/clif && docker compose -f docker-compose.gcp-node1.yml ps
"

# Node2
gcloud compute ssh clif-node2 --zone=us-central1-a --command="
    cd /opt/clif && docker compose -f docker-compose.gcp-node2.yml ps
"
```

### View logs
```bash
# Node1 specific service
gcloud compute ssh clif-node1 --zone=us-central1-a --command="
    cd /opt/clif && docker compose -f docker-compose.gcp-node1.yml logs -f clickhouse01
"

# Node2 specific service
gcloud compute ssh clif-node2 --zone=us-central1-a --command="
    cd /opt/clif && docker compose -f docker-compose.gcp-node2.yml logs -f clif-triage-agent
"
```

### Verify cross-node connectivity
```bash
# From Node2, check Node1 Redpanda
gcloud compute ssh clif-node2 --zone=us-central1-a --command="
    curl -sf http://<NODE1_INT>:9644/v1/status/ready && echo 'Redpanda OK'
"

# From Node2, check Node1 ClickHouse
gcloud compute ssh clif-node2 --zone=us-central1-a --command="
    curl -sf 'http://<NODE1_INT>:8123/?query=SELECT+1' && echo 'ClickHouse OK'
"
```

### Restart a single node
```bash
# Restart Node2 only (preserves Node1 data)
gcloud compute ssh clif-node2 --zone=us-central1-a --command="
    cd /opt/clif
    docker compose -f docker-compose.gcp-node2.yml down
    docker compose -f docker-compose.gcp-node2.yml --env-file .env.gcp-2node up -d
"
```

## Comparison: Single-VM vs 2-Node

| Aspect | Single VM (GCP) | 2-Node (GCP) | Local (PC1+PC2) |
|--------|----------------|---------------|------------------|
| Machine | 1× N4D-12 (32GB) | N1-14 (24GB) + N1-12 (20GB) | 2× i5 (16GB) |
| Total CPU | 12 vCPU | 26 vCPU | 24 logical |
| Total RAM | 32 GB | 44 GB | 32 GB |
| Redpanda | 1 broker (RF=1) | 3 brokers (RF=3) | 3 brokers (RF=3) |
| ClickHouse | 1 node (embedded keeper) | 2 nodes + Keeper | 2 nodes + Keeper |
| Triage agents | 2 | 4 | 4 |
| Hunter agents | 1 | 2 | 2 |
| Verifier agents | 1 | 2 | 2 |
| Durability | No replication | Full RF=3/2 | Full RF=3/2 |
| Cost | ~$4.10/day | ~$21.10/day | $0 |
