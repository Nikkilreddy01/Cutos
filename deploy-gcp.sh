#!/usr/bin/env bash
# =============================================================================
# CLIF — GCP Single-VM Deployment Script
# =============================================================================
# Creates a GCE N4D instance (12 vCPU / 32 GB RAM) and deploys CLIF.
#
# Prerequisites:
#   - gcloud CLI installed and authenticated
#   - GCP project selected: gcloud config set project <PROJECT_ID>
#   - Billing account linked
#
# Usage:
#   chmod +x deploy-gcp.sh
#   ./deploy-gcp.sh              # Create VM + deploy
#   ./deploy-gcp.sh --deploy     # Deploy to existing VM only
#   ./deploy-gcp.sh --teardown   # Delete VM
# =============================================================================
set -euo pipefail

# ── Configuration ──────────────────────────────────────────────────────────
PROJECT_ID="${GCP_PROJECT_ID:-$(gcloud config get-value project 2>/dev/null)}"
ZONE="${GCP_ZONE:-us-central1-a}"
INSTANCE_NAME="${GCP_INSTANCE:-clif-demo}"
MACHINE_TYPE="n4d-standard-12"    # 12 vCPU / 32 GB RAM
DISK_SIZE="100"                    # GB pd-ssd
IMAGE_FAMILY="ubuntu-2404-lts-amd64"
IMAGE_PROJECT="ubuntu-os-cloud"

# Firewall rule name
FW_RULE="allow-clif-demo"

# Ports to expose: Dashboard(3001), Grafana(3002), SecureBank(5000),
# Vector syslog(1514), RP Console(8080), MinIO Console(9003),
# Redpanda Kafka external(19092), Pandaproxy external(18082),
# Prometheus(9090), ClickHouse HTTP(8123)
OPEN_PORTS="tcp:3001,tcp:3002,tcp:5000,tcp:1514,tcp:8080,tcp:9003,tcp:19092,tcp:18082,tcp:9090,tcp:8123"

echo "═══════════════════════════════════════════════════════════════════"
echo "  CLIF GCP Deployment — ${MACHINE_TYPE} (Budget: \$300)"
echo "  Project: ${PROJECT_ID}  Zone: ${ZONE}"
echo "═══════════════════════════════════════════════════════════════════"

# ── Teardown ──────────────────────────────────────────────────────────────
if [[ "${1:-}" == "--teardown" ]]; then
    echo "Deleting instance ${INSTANCE_NAME}..."
    gcloud compute instances delete "${INSTANCE_NAME}" \
        --zone="${ZONE}" --quiet || true
    gcloud compute firewall-rules delete "${FW_RULE}" --quiet || true
    echo "Done. VM deleted."
    exit 0
fi

# ── Create VM (skip if --deploy) ─────────────────────────────────────────
if [[ "${1:-}" != "--deploy" ]]; then
    echo ""
    echo "── Step 1: Creating GCE instance ──"
    gcloud compute instances create "${INSTANCE_NAME}" \
        --zone="${ZONE}" \
        --machine-type="${MACHINE_TYPE}" \
        --boot-disk-size="${DISK_SIZE}GB" \
        --boot-disk-type=pd-ssd \
        --image-family="${IMAGE_FAMILY}" \
        --image-project="${IMAGE_PROJECT}" \
        --tags="clif-demo" \
        --metadata=startup-script='#!/bin/bash
# Install Docker
curl -fsSL https://get.docker.com | sh
usermod -aG docker $(logname 2>/dev/null || echo ubuntu)
systemctl enable docker
systemctl start docker
# Install Docker Compose plugin
mkdir -p /usr/local/lib/docker/cli-plugins
curl -fsSL "https://github.com/docker/compose/releases/latest/download/docker-compose-linux-x86_64" \
    -o /usr/local/lib/docker/cli-plugins/docker-compose
chmod +x /usr/local/lib/docker/cli-plugins/docker-compose
# Kernel tuning for Redpanda + ClickHouse
sysctl -w vm.max_map_count=262144
sysctl -w net.core.somaxconn=65535
sysctl -w fs.file-max=1048576
echo "vm.max_map_count=262144" >> /etc/sysctl.conf
echo "net.core.somaxconn=65535" >> /etc/sysctl.conf
echo "fs.file-max=1048576" >> /etc/sysctl.conf
echo "* - nofile 1048576" >> /etc/security/limits.conf
echo "Docker + kernel tuning complete."
'

    echo ""
    echo "── Step 2: Creating firewall rule ──"
    gcloud compute firewall-rules create "${FW_RULE}" \
        --allow="${OPEN_PORTS}" \
        --target-tags="clif-demo" \
        --source-ranges="0.0.0.0/0" \
        --description="CLIF demo ports" \
        2>/dev/null || echo "(firewall rule already exists)"

    echo ""
    echo "Waiting 30s for Docker startup script to complete..."
    sleep 30
fi

# ── Get External IP ──────────────────────────────────────────────────────
EXTERNAL_IP=$(gcloud compute instances describe "${INSTANCE_NAME}" \
    --zone="${ZONE}" --format='get(networkInterfaces[0].accessConfigs[0].natIP)')
echo ""
echo "── VM External IP: ${EXTERNAL_IP} ──"

# ── Step 3: Upload CLIF repo ────────────────────────────────────────────
echo ""
echo "── Step 3: Uploading CLIF to VM ──"

# Create a tar of essential files (exclude large/unnecessary items)
TAR_FILE="/tmp/clif-deploy.tar.gz"
tar czf "${TAR_FILE}" \
    --exclude='__pycache__' \
    --exclude='.git' \
    --exclude='node_modules' \
    --exclude='*.pyc' \
    --exclude='_*.txt' \
    --exclude='_*.json' \
    --exclude='debug_*.txt' \
    --exclude='test_output.txt' \
    --exclude='benchmark_results.json' \
    -C "$(dirname "$0")" .

gcloud compute scp "${TAR_FILE}" "${INSTANCE_NAME}:/tmp/clif-deploy.tar.gz" \
    --zone="${ZONE}"

gcloud compute ssh "${INSTANCE_NAME}" --zone="${ZONE}" --command="
    sudo mkdir -p /opt/clif
    sudo tar xzf /tmp/clif-deploy.tar.gz -C /opt/clif
    sudo chown -R \$(whoami):\$(whoami) /opt/clif
    rm /tmp/clif-deploy.tar.gz
"

# ── Step 4: Set external IP in env ──────────────────────────────────────
echo ""
echo "── Step 4: Configuring environment ──"
gcloud compute ssh "${INSTANCE_NAME}" --zone="${ZONE}" --command="
    cd /opt/clif
    sed -i \"s/^GCP_EXTERNAL_IP=.*/GCP_EXTERNAL_IP=${EXTERNAL_IP}/\" .env.gcp
"

# ── Step 5: Build and start ─────────────────────────────────────────────
echo ""
echo "── Step 5: Building and starting CLIF ──"
gcloud compute ssh "${INSTANCE_NAME}" --zone="${ZONE}" --command="
    cd /opt/clif
    docker compose -f docker-compose.gcp.yml --env-file .env.gcp build --parallel
    docker compose -f docker-compose.gcp.yml --env-file .env.gcp up -d
    echo ''
    echo 'Waiting for services to start...'
    sleep 15
    docker compose -f docker-compose.gcp.yml ps
"

echo ""
echo "═══════════════════════════════════════════════════════════════════"
echo "  CLIF deployed successfully!"
echo ""
echo "  Dashboard:       http://${EXTERNAL_IP}:3001"
echo "  Grafana:         http://${EXTERNAL_IP}:3002"
echo "  SecureBank:      http://${EXTERNAL_IP}:5000"
echo "  RP Console:      http://${EXTERNAL_IP}:8080"
echo "  MinIO Console:   http://${EXTERNAL_IP}:9003"
echo "  Vector Syslog:   ${EXTERNAL_IP}:1514"
echo ""
echo "  SSH: gcloud compute ssh ${INSTANCE_NAME} --zone=${ZONE}"
echo "  Logs: docker compose -f docker-compose.gcp.yml logs -f"
echo ""
echo "  Estimated cost: ~\$4.10/day (\$123/month)"
echo "  Budget remaining: ~\$177 of \$300"
echo "═══════════════════════════════════════════════════════════════════"
