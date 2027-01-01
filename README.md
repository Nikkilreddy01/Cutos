# Cutos

**A self-hosted AI SIEM that collects security logs, investigates threats automatically, and gives your team clear, explainable alerts — without per-GB SaaS pricing.**

<p align="left">
  <a href="https://github.com/Nikkilreddy01/Cutos/actions/workflows/ci.yml"><img src="https://github.com/Nikkilreddy01/Cutos/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/security-policy-blue" alt="Security Policy" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="License: Apache-2.0" /></a>
</p>

---

## What Cutos Does

- **Collect & store fast** — Ingests syslog, JSON, and CEF logs into **ClickHouse** via **Vector** and **Redpanda** (with tiered object storage and DLQ support).
- **Investigate automatically** — Routes suspicious events through **Triage → Hunter → Verifier → XAI** agents so analysts get verified verdicts instead of raw noise.
- **Detect across the kill chain** — Backtest Sigma rules before rollout. ATT&CK tags describe the rule inventory and do not measure detection coverage.
- **Respond safely** — Includes dry-run SOAR playbooks, approval gates, RBAC, hash-chained audit logs, and **Slack / Teams / PagerDuty / Jira** notifications.
- **Stay audit-ready** — Maps detections directly to **SOC 2, ISO 27001, PCI-DSS, and NIST 800-53**, with Merkle-chained evidence integrity.
- **Scale on your terms** — Deploy with Docker Compose, Kustomize, or Helm (with optional KEDA lag-based autoscaling and tenant isolation).

## How It Works

```mermaid
flowchart LR
  A["Logs (Cloud, Sysmon, Network)"] --> B["Vector + Redpanda"]
  B --> C["Go Consumer"]
  C --> D["ClickHouse + MinIO"]
  D --> E["AI Agents (Triage → Hunter → Verifier)"]
  E --> F["SOC Dashboard & SOAR"]
```

## Quick Start

```bash
git clone https://github.com/Nikkilreddy01/Cutos.git
cd Cutos

# Validate detection rules, ATT&CK coverage, and compliance mapping
python3 scripts/security/validate_sigma_rules.py
python3 scripts/security/mitre_coverage.py
python3 scripts/security/compliance_report.py

# Estimate storage and nodes for your target EPS
python3 scripts/ops/sizing_estimator.py --eps 25000

# Start the full stack (configure .env first)
cp .env.example .env
docker compose -f docker-compose.gcp-full.yml up -d
```

## Why Cutos

| | Cutos | DIY ELK Stack | SaaS SIEM |
|---|---|---|---|
| **Pricing** | Self-hosted | Self-hosted (high RAM cost) | Per-GB ingestion fees |
| **Alert triage** | Autonomous AI agents + XAI | Manual queries | Paid add-ons |
| **Compliance mapping** | Built-in (SOC 2, ISO, PCI, NIST) | Manual | Paid tier |
| **Evidence integrity** | SHA-256 Merkle + audit chain | Manual | Varies |

## Documentation

- **[Technical Architecture, Benchmarks & Tests](docs/ARCHITECTURE.md)** — full system design, ClickHouse schema, benchmark numbers, deployment guides, and troubleshooting
- **[Phase 0 rollout](docs/PHASE_0.md)** — credentials, schema migration and compatibility
- **[Phase 1 implementation and test results](docs/PHASE_1.md)** — local evidence, operating instructions and open work
- **[Synthetic incident playground](demo/playground/README.md)** — replay, recording and offline verification
- **[Security Policy](SECURITY.md)** — vulnerability reporting and production checklist
- **[Helm Chart](charts/cutos/)** — Kubernetes install with optional KEDA autoscaling & tenant isolation
- **[Connector Catalog](connectors/catalog.json)** — CloudTrail, Entra ID, Google Workspace, Okta, GitHub Audit, CrowdStrike, Defender, K8s Audit, VPC Flow Logs

## Author

Built and led by **Ram Nikhil Reddy** ([`@Nikkilreddy01`](https://github.com/Nikkilreddy01)).

## License

Licensed under the [Apache License 2.0](LICENSE).
