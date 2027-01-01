# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in **Cutos**, please do **not** open a public issue with exploit details. Report it privately through GitHub Security Advisories for this repository, including:

- Affected component and commit SHA
- Reproduction steps or proof of concept
- Impact assessment and suggested remediation (if available)

## Production Security Checklist

Before deploying Cutos in production:

1. **Secrets:** Never commit real credentials or `.env` files. Inject credentials via External Secrets, Sealed Secrets, Vault, or runtime environment variables. Run `python3 scripts/security/check_secrets.py` in CI.
2. **Authentication:** Set `CUTOS_AUTH_USER`, `CUTOS_AUTH_PASS` and a unique random `CUTOS_AUTH_SECRET` (minimum 32 characters) per deployment. Set `CUTOS_HTTPS=true` behind TLS. See the [upgrade guide](docs/PHASE_0.md) for roles and legacy aliases.
3. **RBAC & Auditing:** API reads require a signed session with at least auditor access except health and login. Response actions require at least analyst. Audit chains are local to a process.
4. **Network Isolation:** Use distinct secrets and data stores per tenant. Enable Kubernetes `NetworkPolicy` and namespace separation (`charts/cutos` `networkPolicy.enabled: true` and `tenant.enabled: true`).
5. **Credential Rotation:** Rotate all database, message-broker, object-storage, Grafana, and HMAC signing credentials regularly.
