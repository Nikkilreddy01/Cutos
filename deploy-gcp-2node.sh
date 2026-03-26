#!/usr/bin/env bash
# =============================================================================
# CLIF — GCP 2-Node Deployment Script
# =============================================================================
# Creates 2× N1-custom GCE instances and deploys
# the full CLIF pipeline across them.
#
#   Node1 (Data Tier):    14 vCPU / 24 GB — Redpanda ×3, ClickHouse ×2 + Keeper, Vector,
#                         Consumer ×2, Dashboard, SecureBank, MinIO
#   Node2 (Compute Tier): 12 vCPU / 20 GB — Triage ×4, Hunter ×2, Verifier ×2, XAI,
#                         LanceDB, Merkle, Prometheus, Grafana
#
# Prerequisites:
#   - gcloud CLI installed and authenticated
#   - GCP project selected: gcloud config set project <PROJECT_ID>
#   - Billing account linked
#
# Usage:
#   chmod +x deploy-gcp-2node.sh
#   ./deploy-gcp-2node.sh                    # Create both VMs + deploy
#   ./deploy-gcp-2node.sh --deploy           # Deploy to existing VMs only
#   ./deploy-gcp-2node.sh --deploy-node1     # Redeploy Node1 only
#   ./deploy-gcp-2node.sh --deploy-node2     # Redeploy Node2 only
#   ./deploy-gcp-2node.sh --teardown         # Delete both VMs
#   ./deploy-gcp-2node.sh --status           # Show VM status + IPs
# =============================================================================
set -euo pipefail

# ── Configuration ──────────────────────────────────────────────────────────
PROJECT_ID="${GCP_PROJECT_ID:-$(gcloud config get-value project 2>/dev/null)}"
ZONE="${GCP_ZONE:-us-central1-a}"
MACHINE_TYPE="n1-custom-12-20480"   # 12 vCPU / 20 GB RAM (Node2)
NODE1_MACHINE_TYPE="e2-custom-14-24576"  # 14 vCPU / 24 GB RAM (Node1)
NODE1_NAME="${GCP_NODE1:-clif-node1}"
NODE2_NAME="${GCP_NODE2:-clif-node2}"
NODE1_DISK="100"                     # GB pd-ssd (data-heavy tier)
NODE2_DISK="80"                      # GB pd-ssd (compute tier)
IMAGE_FAMILY="ubuntu-2404-lts-amd64"
IMAGE_PROJECT="ubuntu-os-cloud"
NETWORK_TAG="clif-cluster"
FW_INTERNAL="allow-clif-internal"
FW_EXTERNAL="allow-clif-external"

# Ports: internal (between nodes), external (browser access)
INTERNAL_PORTS="tcp:8123,tcp:9000,tcp:9001,tcp:9002,tcp:9003,tcp:12181,tcp:17092,tcp:29900,tcp:39092,tcp:18082,tcp:28082,tcp:38082,tcp:9644,tcp:9645,tcp:9646,tcp:9363,tcp:9364,tcp:8100,tcp:8200,tcp:8300,tcp:8301,tcp:8302,tcp:8303,tcp:8400,tcp:8401,tcp:8500,tcp:8501,tcp:9090,tcp:9093,tcp:33145"
EXTERNAL_PORTS="tcp:3001,tcp:3002,tcp:5000,tcp:1514,tcp:8080,tcp:9003,tcp:9090,tcp:8123"

echo "═══════════════════════════════════════════════════════════════════"
echo "  CLIF GCP 2-Node Deployment"
echo "  Machine: ${MACHINE_TYPE} (12 vCPU / 20 GB RAM × 2)"
echo "  Project: ${PROJECT_ID}  Zone: ${ZONE}"
echo "═══════════════════════════════════════════════════════════════════"

# ── Startup script (Docker + kernel tuning) ────────────────────────────────
STARTUP_SCRIPT='#!/bin/bash
set -e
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

# ═══════════════════════════════════════════════════════════════════════════
# Helper Functions
# ═══════════════════════════════════════════════════════════════════════════

get_internal_ip() {
    gcloud compute instances describe "$1" \
        --zone="${ZONE}" --format='get(networkInterfaces[0].networkIP)' 2>/dev/null
}

get_external_ip() {
    gcloud compute instances describe "$1" \
        --zone="${ZONE}" --format='get(networkInterfaces[0].accessConfigs[0].natIP)' 2>/dev/null
}

wait_for_ssh() {
    local instance="$1"
    local max_attempts=30
    echo "  Waiting for SSH on ${instance}..."
    for i in $(seq 1 ${max_attempts}); do
        if gcloud compute ssh "${instance}" --zone="${ZONE}" --command="echo ready" &>/dev/null; then
            echo "  SSH ready on ${instance}."
            return 0
        fi
        sleep 5
    done
    echo "  WARNING: SSH timeout on ${instance}, continuing..."
    return 1
}

upload_clif() {
    local instance="$1"
    echo "  Uploading CLIF to ${instance}..."
    TAR_FILE="/tmp/clif-deploy-${instance}.tar.gz"
    tar czf "${TAR_FILE}" \
        --exclude='__pycache__' \
        --exclude='.git' \
        --exclude='node_modules' \
        --exclude='.next' \
        --exclude='*.pyc' \
        --exclude='_*.txt' \
        --exclude='_*.json' \
        --exclude='debug_*.txt' \
        --exclude='agents/Data' \
        -C "$(dirname "$0")" .

    gcloud compute scp "${TAR_FILE}" "${instance}:/tmp/clif-deploy.tar.gz" \
        --zone="${ZONE}"

    gcloud compute ssh "${instance}" --zone="${ZONE}" --command="
        sudo mkdir -p /opt/clif
        sudo tar xzf /tmp/clif-deploy.tar.gz -C /opt/clif
        sudo chown -R \$(whoami):\$(whoami) /opt/clif
        rm /tmp/clif-deploy.tar.gz
    "
    rm -f "${TAR_FILE}"
    echo "  CLIF uploaded to ${instance}."
}

set_env_ips() {
    local node1_int="$1" node2_int="$2" node1_ext="$3" node2_ext="$4"
    for instance in "${NODE1_NAME}" "${NODE2_NAME}"; do
        gcloud compute ssh "${instance}" --zone="${ZONE}" --command="
            cd /opt/clif
            sed -i 's/^NODE1_INTERNAL_IP=.*/NODE1_INTERNAL_IP=${node1_int}/' .env.gcp-2node
            sed -i 's/^NODE2_INTERNAL_IP=.*/NODE2_INTERNAL_IP=${node2_int}/' .env.gcp-2node
            sed -i 's/^NODE1_EXTERNAL_IP=.*/NODE1_EXTERNAL_IP=${node1_ext}/' .env.gcp-2node
            sed -i 's/^NODE2_EXTERNAL_IP=.*/NODE2_EXTERNAL_IP=${node2_ext}/' .env.gcp-2node
            sed -i 's/^NODE1_IP=.*/NODE1_IP=${node1_int}/' .env.gcp-2node
        "
    done
    echo "  Environment IPs configured on both nodes."
}

build_and_start_node1() {
    echo ""
    echo "── Building & starting Node1 (Data Tier) ──"
    gcloud compute ssh "${NODE1_NAME}" --zone="${ZONE}" --command="
        cd /opt/clif
        docker compose -f docker-compose.gcp-node1.yml --env-file .env.gcp-2node build --parallel 2>&1 | tail -5
        docker compose -f docker-compose.gcp-node1.yml --env-file .env.gcp-2node up -d
        echo ''
        echo 'Waiting 30s for data services to stabilise...'
        sleep 30
        docker compose -f docker-compose.gcp-node1.yml ps --format 'table {{.Name}}\t{{.Status}}\t{{.Ports}}'
    "
}

build_and_start_node2() {
    echo ""
    echo "── Building & starting Node2 (Compute Tier) ──"
    gcloud compute ssh "${NODE2_NAME}" --zone="${ZONE}" --command="
        cd /opt/clif
        docker compose -f docker-compose.gcp-node2.yml --env-file .env.gcp-2node build --parallel 2>&1 | tail -5
        docker compose -f docker-compose.gcp-node2.yml --env-file .env.gcp-2node up -d
        echo ''
        echo 'Waiting 30s for compute services to start...'
        sleep 30
        docker compose -f docker-compose.gcp-node2.yml ps --format 'table {{.Name}}\t{{.Status}}\t{{.Ports}}'
    "
}

# ═══════════════════════════════════════════════════════════════════════════
# Command: --teardown
# ═══════════════════════════════════════════════════════════════════════════
if [[ "${1:-}" == "--teardown" ]]; then
    echo "Deleting instances..."
    gcloud compute instances delete "${NODE1_NAME}" "${NODE2_NAME}" \
        --zone="${ZONE}" --quiet 2>/dev/null || true
    gcloud compute firewall-rules delete "${FW_INTERNAL}" --quiet 2>/dev/null || true
    gcloud compute firewall-rules delete "${FW_EXTERNAL}" --quiet 2>/dev/null || true
    echo "Done. Both VMs and firewall rules deleted."
    exit 0
fi

# ═══════════════════════════════════════════════════════════════════════════
# Command: --status
# ═══════════════════════════════════════════════════════════════════════════
if [[ "${1:-}" == "--status" ]]; then
    echo ""
    echo "── Node1 (${NODE1_NAME}) ──"
    gcloud compute instances describe "${NODE1_NAME}" --zone="${ZONE}" \
        --format='table(name, status, networkInterfaces[0].networkIP, networkInterfaces[0].accessConfigs[0].natIP)' 2>/dev/null || echo "  Not found"
    echo ""
    echo "── Node2 (${NODE2_NAME}) ──"
    gcloud compute instances describe "${NODE2_NAME}" --zone="${ZONE}" \
        --format='table(name, status, networkInterfaces[0].networkIP, networkInterfaces[0].accessConfigs[0].natIP)' 2>/dev/null || echo "  Not found"
    exit 0
fi

# ═══════════════════════════════════════════════════════════════════════════
# Command: --deploy-node1 (redeploy to existing Node1 only)
# ═══════════════════════════════════════════════════════════════════════════
if [[ "${1:-}" == "--deploy-node1" ]]; then
    upload_clif "${NODE1_NAME}"
    NODE1_INT=$(get_internal_ip "${NODE1_NAME}")
    NODE2_INT=$(get_internal_ip "${NODE2_NAME}")
    NODE1_EXT=$(get_external_ip "${NODE1_NAME}")
    NODE2_EXT=$(get_external_ip "${NODE2_NAME}")
    set_env_ips "${NODE1_INT}" "${NODE2_INT}" "${NODE1_EXT}" "${NODE2_EXT}"
    build_and_start_node1
    echo ""
    echo "Node1 redeployed. Dashboard: http://${NODE1_EXT}:3001"
    exit 0
fi

# ═══════════════════════════════════════════════════════════════════════════
# Command: --deploy-node2 (redeploy to existing Node2 only)
# ═══════════════════════════════════════════════════════════════════════════
if [[ "${1:-}" == "--deploy-node2" ]]; then
    upload_clif "${NODE2_NAME}"
    NODE1_INT=$(get_internal_ip "${NODE1_NAME}")
    NODE2_INT=$(get_internal_ip "${NODE2_NAME}")
    NODE1_EXT=$(get_external_ip "${NODE1_NAME}")
    NODE2_EXT=$(get_external_ip "${NODE2_NAME}")
    set_env_ips "${NODE1_INT}" "${NODE2_INT}" "${NODE1_EXT}" "${NODE2_EXT}"
    build_and_start_node2
    echo ""
    echo "Node2 redeployed. Grafana: http://${NODE2_EXT}:3002"
    exit 0
fi

# ═══════════════════════════════════════════════════════════════════════════
# Command: --deploy (redeploy to both existing VMs)
# ═══════════════════════════════════════════════════════════════════════════
if [[ "${1:-}" == "--deploy" ]]; then
    echo ""
    echo "── Uploading CLIF to both nodes ──"
    upload_clif "${NODE1_NAME}"
    upload_clif "${NODE2_NAME}"

    NODE1_INT=$(get_internal_ip "${NODE1_NAME}")
    NODE2_INT=$(get_internal_ip "${NODE2_NAME}")
    NODE1_EXT=$(get_external_ip "${NODE1_NAME}")
    NODE2_EXT=$(get_external_ip "${NODE2_NAME}")
    set_env_ips "${NODE1_INT}" "${NODE2_INT}" "${NODE1_EXT}" "${NODE2_EXT}"

    build_and_start_node1
    build_and_start_node2

    echo ""
    echo "═══════════════════════════════════════════════════════════════════"
    echo "  Both nodes redeployed!"
    echo "  Dashboard: http://${NODE1_EXT}:3001"
    echo "  Grafana:   http://${NODE2_EXT}:3002"
    echo "═══════════════════════════════════════════════════════════════════"
    exit 0
fi

# ═══════════════════════════════════════════════════════════════════════════
# Full Deployment: Create VMs + Deploy
# ═══════════════════════════════════════════════════════════════════════════

echo ""
echo "── Step 1: Creating GCE instances ──"

# Create Node1 (Data Tier)
echo "  Creating ${NODE1_NAME} (${NODE1_MACHINE_TYPE}, ${NODE1_DISK}GB pd-ssd)..."
gcloud compute instances create "${NODE1_NAME}" \
    --zone="${ZONE}" \
    --machine-type="${NODE1_MACHINE_TYPE}" \
    --boot-disk-size="${NODE1_DISK}GB" \
    --boot-disk-type=pd-ssd \
    --image-family="${IMAGE_FAMILY}" \
    --image-project="${IMAGE_PROJECT}" \
    --tags="${NETWORK_TAG}" \
    --metadata=startup-script="${STARTUP_SCRIPT}"

# Create Node2 (Compute Tier)
echo "  Creating ${NODE2_NAME} (${MACHINE_TYPE}, ${NODE2_DISK}GB pd-ssd)..."
gcloud compute instances create "${NODE2_NAME}" \
    --zone="${ZONE}" \
    --machine-type="${MACHINE_TYPE}" \
    --boot-disk-size="${NODE2_DISK}GB" \
    --boot-disk-type=pd-ssd \
    --image-family="${IMAGE_FAMILY}" \
    --image-project="${IMAGE_PROJECT}" \
    --tags="${NETWORK_TAG}" \
    --metadata=startup-script="${STARTUP_SCRIPT}"

echo ""
echo "── Step 2: Creating firewall rules ──"

# Internal: all traffic between CLIF nodes (VPC network)
gcloud compute firewall-rules create "${FW_INTERNAL}" \
    --allow="tcp,udp,icmp" \
    --source-tags="${NETWORK_TAG}" \
    --target-tags="${NETWORK_TAG}" \
    --description="CLIF inter-node communication (VPC)" \
    2>/dev/null || echo "  (internal firewall rule already exists)"

# External: browser-accessible ports only
gcloud compute firewall-rules create "${FW_EXTERNAL}" \
    --allow="${EXTERNAL_PORTS}" \
    --target-tags="${NETWORK_TAG}" \
    --source-ranges="0.0.0.0/0" \
    --description="CLIF external access (Dashboard, Grafana, etc.)" \
    2>/dev/null || echo "  (external firewall rule already exists)"

echo ""
echo "── Step 3: Waiting for Docker startup scripts ──"
sleep 30

# Wait for SSH
wait_for_ssh "${NODE1_NAME}"
wait_for_ssh "${NODE2_NAME}"

# Verify Docker is ready
echo "  Verifying Docker on both nodes..."
for instance in "${NODE1_NAME}" "${NODE2_NAME}"; do
    for attempt in $(seq 1 12); do
        if gcloud compute ssh "${instance}" --zone="${ZONE}" \
            --command="docker info &>/dev/null && echo 'Docker ready'" 2>/dev/null | grep -q "Docker ready"; then
            echo "  Docker ready on ${instance}."
            break
        fi
        echo "  Docker not ready on ${instance}, waiting 10s... (${attempt}/12)"
        sleep 10
    done
done

echo ""
echo "── Step 4: Getting VPC internal IPs ──"
NODE1_INT=$(get_internal_ip "${NODE1_NAME}")
NODE2_INT=$(get_internal_ip "${NODE2_NAME}")
NODE1_EXT=$(get_external_ip "${NODE1_NAME}")
NODE2_EXT=$(get_external_ip "${NODE2_NAME}")

echo "  Node1: internal=${NODE1_INT}  external=${NODE1_EXT}"
echo "  Node2: internal=${NODE2_INT}  external=${NODE2_EXT}"

echo ""
echo "── Step 5: Uploading CLIF to both nodes ──"
upload_clif "${NODE1_NAME}"
upload_clif "${NODE2_NAME}"

echo ""
echo "── Step 6: Configuring environment IPs ──"
set_env_ips "${NODE1_INT}" "${NODE2_INT}" "${NODE1_EXT}" "${NODE2_EXT}"

echo ""
echo "── Step 7: Building & starting services ──"

# Start Node1 first (data tier must be ready before compute tier)
build_and_start_node1

# Then Node2 (agents connect to Node1's Redpanda + ClickHouse)
build_and_start_node2

echo ""
echo "═══════════════════════════════════════════════════════════════════"
echo "  CLIF 2-Node Cluster deployed successfully!"
echo ""
echo "  ┌─────────────────────────────────────────────────────────────┐"
echo "  │ Node1 (Data):    ${NODE1_EXT} (internal: ${NODE1_INT})"
echo "  │ Node2 (Compute): ${NODE2_EXT} (internal: ${NODE2_INT})"
echo "  └─────────────────────────────────────────────────────────────┘"
echo ""
echo "  Dashboard:       http://${NODE1_EXT}:3001"
echo "  Grafana:         http://${NODE2_EXT}:3002"
echo "  SecureBank:      http://${NODE1_EXT}:5000"
echo "  RP Console:      http://${NODE2_EXT}:8080"
echo "  MinIO Console:   http://${NODE1_EXT}:9003"
echo "  Prometheus:      http://${NODE2_EXT}:9090"
echo "  ClickHouse HTTP: http://${NODE1_EXT}:8123"
echo "  Vector Syslog:   ${NODE1_EXT}:1514"
echo ""
echo "  SSH:"
echo "    gcloud compute ssh ${NODE1_NAME} --zone=${ZONE}"
echo "    gcloud compute ssh ${NODE2_NAME} --zone=${ZONE}"
echo ""
echo "  Logs:"
echo "    Node1: cd /opt/clif && docker compose -f docker-compose.gcp-node1.yml logs -f"
echo "    Node2: cd /opt/clif && docker compose -f docker-compose.gcp-node2.yml logs -f"
echo ""
echo "  Estimated cost:"
echo "    N1-custom-12-20480: ~\$0.38/hr × 2 = ~\$0.76/hr"
echo "    pd-ssd 230GB total: ~\$0.17/hr"
echo "    Total: ~\$0.93/hr = ~\$22.32/day = ~\$670/month"
echo "    Budget: Within \$300 free trial for ~13 days"
echo "═══════════════════════════════════════════════════════════════════"
