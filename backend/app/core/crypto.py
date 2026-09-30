"""
Field-level encryption at rest (NFR-05: "All data transmission and storage
encrypted... TLS 1.3 + AES-256 at rest").

TLS in transit is handled by an external reverse proxy / load balancer (see
README "Security notes") - that half of NFR-05 is unrelated to application
code. This module implements the other half: AES-256-GCM encryption of the
most sensitive column actually stored by the system,
`query_history.result_json` (the full interpretation report body, which can
echo back a user-supplied technology stack/version string).

Scope, disclosed honestly: this is application-layer, column-level
encryption for one specific sensitive payload - it is NOT full-disk or
full-database transparent encryption. Metadata columns used for search and
sorting (cve_id, query_input, severity, timestamps, etc.) are intentionally
left in plaintext, since FR-08 requires them to remain searchable/sortable
via plain SQL (ILIKE / ORDER BY), which encrypted values cannot support
without a much larger encrypted-search subsystem out of scope here. Full
volume/disk-level encryption of the PostgreSQL and Redis data directories is
expected to be provided by the hosting platform (e.g. AWS EBS encryption,
GCP Persistent Disk encryption, an encrypted LUKS volume for a self-managed
host) - the same honest split already used for TLS termination.
"""
from __future__ import annotations

import base64
import hashlib
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.core.config import get_settings

_ENC_PREFIX = "enc:"


def _get_key() -> bytes:
    settings = get_settings()
    if settings.ENCRYPTION_KEY:
        try:
            key = base64.b64decode(settings.ENCRYPTION_KEY, validate=True)
        except Exception as exc:  # noqa: BLE001
            raise ValueError("ENCRYPTION_KEY must be valid base64") from exc
        if len(key) != 32:
            raise ValueError(
                f"ENCRYPTION_KEY must decode to exactly 32 bytes for AES-256 (got {len(key)})"
            )
        return key
    # Dev/demo fallback so the app still runs without an extra setup step -
    # see the config.py docstring for ENCRYPTION_KEY. Not recommended for
    # production: set a dedicated ENCRYPTION_KEY instead.
    return hashlib.sha256(settings.JWT_SECRET_KEY.encode("utf-8")).digest()


def encrypt_str(plaintext: str | None) -> str | None:
    """AES-256-GCM encrypt a string, returning a base64 token prefixed with
    'enc:'. None/empty input is passed through unchanged."""
    if not plaintext:
        return plaintext
    key = _get_key()
    nonce = os.urandom(12)  # 96-bit nonce, standard for AES-GCM
    ciphertext = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), None)
    return _ENC_PREFIX + base64.b64encode(nonce + ciphertext).decode("ascii")


def decrypt_str(token: str | None) -> str | None:
    """Decrypt a value produced by encrypt_str. A value that does NOT carry
    the 'enc:' prefix is returned unchanged - this makes the change
    backward-compatible with any row written before encryption was added,
    rather than crashing on old data."""
    if not token or not token.startswith(_ENC_PREFIX):
        return token
    raw = base64.b64decode(token[len(_ENC_PREFIX) :])
    nonce, ciphertext = raw[:12], raw[12:]
    key = _get_key()
    plaintext = AESGCM(key).decrypt(nonce, ciphertext, None)
    return plaintext.decode("utf-8")
