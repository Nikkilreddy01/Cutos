"""Per-tenant GDPR envelope encryption & cryptographic key destruction (crypto-shredding).

Uses AES-256-GCM via `cryptography.hazmat` with an isolated DEK per tenant wrapped by a
caller-supplied KEK (replace local KEK provider with AWS KMS / GCP KMS / Vault in prod).
"""
from __future__ import annotations

import base64
import hashlib
import os
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class TenantKeyStore:
    def __init__(self, master_key: bytes | None = None) -> None:
        raw = master_key if master_key is not None else os.urandom(32)
        if len(raw) != 32:
            raise ValueError("master_key must be 32 bytes (AES-256)")
        self._kek = AESGCM(raw)
        self._wrapped_deks: dict[str, dict[str, str]] = {}
        self._shredded: set[str] = set()

    def ensure_tenant_key(self, tenant_id: str) -> str:
        if tenant_id in self._shredded:
            raise RuntimeError(f"tenant key shredded: {tenant_id}")
        if tenant_id not in self._wrapped_deks:
            dek = os.urandom(32)
            nonce = os.urandom(12)
            wrapped = self._kek.encrypt(nonce, dek, tenant_id.encode("utf-8"))
            self._wrapped_deks[tenant_id] = {
                "nonce": base64.b64encode(nonce).decode("ascii"),
                "wrapped_dek": base64.b64encode(wrapped).decode("ascii"),
                "fingerprint": hashlib.sha256(dek).hexdigest()[:16],
            }
        return self._wrapped_deks[tenant_id]["fingerprint"]

    def _unwrap(self, tenant_id: str) -> bytes:
        if tenant_id in self._shredded or tenant_id not in self._wrapped_deks:
            raise KeyError(f"no active key for tenant: {tenant_id}")
        rec = self._wrapped_deks[tenant_id]
        nonce = base64.b64decode(rec["nonce"])
        wrapped = base64.b64decode(rec["wrapped_dek"])
        return self._kek.decrypt(nonce, wrapped, tenant_id.encode("utf-8"))

    def encrypt_record(self, tenant_id: str, plaintext: bytes) -> dict[str, str]:
        fp = self.ensure_tenant_key(tenant_id)
        dek = self._unwrap(tenant_id)
        nonce = os.urandom(12)
        ct = AESGCM(dek).encrypt(nonce, plaintext, tenant_id.encode("utf-8"))
        return {
            "tenant_id": tenant_id,
            "key_fingerprint": fp,
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "ciphertext": base64.b64encode(ct).decode("ascii"),
        }

    def decrypt_record(self, envelope: dict[str, str]) -> bytes:
        tenant_id = envelope["tenant_id"]
        dek = self._unwrap(tenant_id)
        nonce = base64.b64decode(envelope["nonce"])
        ct = base64.b64decode(envelope["ciphertext"])
        return AESGCM(dek).decrypt(nonce, ct, tenant_id.encode("utf-8"))

    def crypto_shred_tenant(self, tenant_id: str) -> dict[str, Any]:
        """Destroy wrapped tenant DEK so all historical ciphertext is permanently unreadable."""
        existed = self._wrapped_deks.pop(tenant_id, None) is not None
        self._shredded.add(tenant_id)
        return {"tenant_id": tenant_id, "key_destroyed": existed, "tombstone": True}
