# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in **Cutos**, please do **not** open a public issue with exploit details. Report it privately through GitHub Security Advisories for this repository, including:

- Affected component and commit SHA
- Reproduction steps or proof of concept
- Impact assessment and suggested remediation (if available)

## Production Security Checklist

Before deploying Cutos in production:

1. **Secrets:** Never commit real credentials or `.env` files. Inject credentials via External Secrets, Sealed Secrets, Vault, or runtime environment variables. Run `python3 scripts/security/check_secrets.py` in CI.
2. **Authentication:** Set strong values for `CLIF_AUTH_USER`, `CLIF_AUTH_PASS`, and `CLIF_AUTH_SECRET` (minimum 32 characters). The dashboard fails closed when `NODE_ENV=production` and these variables are unset.
3. **RBAC & Auditing:** Response endpoints (`/api/soar/playbooks`, `/api/block-ip`) require `analyst` role or higher and emit SHA-256 hash-chained audit events (`stream: "cutos_audit"`).
4. **Network Isolation:** Enable Kubernetes `NetworkPolicy` and tenant isolation (`charts/cutos` `networkPolicy.enabled: true` and `tenant.enabled: true`).
5. **Credential Rotation:** Rotate all database, message-broker, object-storage, Grafana, and HMAC signing credentials regularly.
