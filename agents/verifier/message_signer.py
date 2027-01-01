"""Sign serialized Hunter and Verifier payloads when a shared key is configured.
Verifier can also require a valid Hunter signature before processing.
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import os
from typing import Optional

log = logging.getLogger(__name__)

# Header name used in Kafka message headers
HMAC_HEADER = "x-clif-hmac"


def signing_enabled() -> bool:
    return bool(os.getenv("CLIF_HMAC_KEY"))


def _get_key() -> bytes:
    if not signing_enabled():
        raise RuntimeError("Set CLIF_HMAC_KEY to enable inter-agent signing")
    return os.environ["CLIF_HMAC_KEY"].encode("utf-8")


def sign(message_bytes: bytes) -> str:
    """
    Compute HMAC-SHA256 signature for a message.

    Args:
        message_bytes: Raw Kafka message value (bytes).

    Returns:
        Hex-encoded HMAC-SHA256 signature string.
    """
    key = _get_key()
    return hmac.new(key, message_bytes, hashlib.sha256).hexdigest()


def verify(message_bytes: bytes, signature: str) -> bool:
    """
    Verify an HMAC-SHA256 signature for a message.

    Uses constant-time comparison to prevent timing attacks.

    Args:
        message_bytes: Raw Kafka message value (bytes).
        signature: Hex-encoded HMAC-SHA256 signature to verify.

    Returns:
        True if the signature is valid, False otherwise.
    """
    key = _get_key()
    expected = hmac.new(key, message_bytes, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)


def make_headers(message_bytes: bytes) -> list:
    """
    Create Kafka headers list with HMAC signature.

    Returns list of (header_name, header_value_bytes) tuples
    compatible with both confluent-kafka and aiokafka.
    """
    if not signing_enabled():
        return []
    sig = sign(message_bytes)
    return [(HMAC_HEADER, sig.encode("utf-8"))]


def extract_and_verify(
    message_value: bytes,
    headers: Optional[list],
) -> bool:
    """
    Extract HMAC header from Kafka message headers and verify.

    Args:
        message_value: Raw Kafka message value (bytes).
        headers: Kafka message headers list (may be None).

    Returns:
        True if signature is present and valid, False otherwise.
    """
    if not headers:
        log.warning("No headers on message — HMAC verification failed")
        return False

    for name, value in headers:
        if name in (HMAC_HEADER, HMAC_HEADER.encode()):
            if isinstance(value, bytes):
                value = value.decode("ascii", errors="replace")
            if not isinstance(value, str) or not value.isascii() or len(value) != 64:
                return False
            return signing_enabled() and verify(message_value, value)
    return False
