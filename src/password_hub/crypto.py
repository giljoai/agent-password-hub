"""Cryptographic primitives built on maintained libraries (Argon2id, AES-GCM)."""

from __future__ import annotations

import base64
import hmac
import os
import secrets

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

DB_KEY_BYTES = 32
SALT_BYTES = 16
NONCE_BYTES = 12
RECOVERY_BYTES = 20  # 160 bits >= 128 bits required
RECOVERY_GROUP = 4  # characters per group
TOKEN_BYTES = 32

# Argon2id parameters tuned for interactive unlock.
ARGON2_TIME_COST = 2
ARGON2_MEMORY_COST = 65536
ARGON2_PARALLELISM = 2
ARGON2_HASH_LEN = 32


def random_db_key() -> bytes:
    return secrets.token_bytes(DB_KEY_BYTES)


def random_bytes(n: int) -> bytes:
    return secrets.token_bytes(n)


def derive_key(password: str, salt: bytes) -> bytes:
    """Derive a 32-byte wrapping key from a password with Argon2id."""
    if not password:
        raise ValueError("password must not be empty")
    return hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=ARGON2_TIME_COST,
        memory_cost=ARGON2_MEMORY_COST,
        parallelism=ARGON2_PARALLELISM,
        hash_len=ARGON2_HASH_LEN,
        type=Type.ID,
    )


def encrypt(key: bytes, plaintext: bytes, aad: bytes | None = None) -> bytes:
    """AES-256-GCM encrypt; returns nonce || ciphertext."""
    nonce = os.urandom(NONCE_BYTES)
    ct = AESGCM(key).encrypt(nonce, plaintext, aad)
    return nonce + ct


def decrypt(key: bytes, blob: bytes, aad: bytes | None = None) -> bytes:
    if len(blob) < NONCE_BYTES + 16:
        raise ValueError("ciphertext too short")
    nonce, ct = blob[:NONCE_BYTES], blob[NONCE_BYTES:]
    return AESGCM(key).decrypt(nonce, ct, aad)


def wrap_key(wrapping_key: bytes, raw_key: bytes, aad: bytes | None = None) -> bytes:
    return encrypt(wrapping_key, raw_key, aad)


def unwrap_key(wrapping_key: bytes, wrapped: bytes, aad: bytes | None = None) -> bytes:
    return decrypt(wrapping_key, wrapped, aad)


def _b32(data: bytes) -> str:
    return base64.b32encode(data).decode("ascii").rstrip("=")


def _unb32(text: str) -> bytes:
    padded = text.upper() + "=" * (-len(text) % 8)
    return base64.b32decode(padded)


def generate_recovery_key() -> str:
    """Generate a grouped, human-transcribable recovery key (160 bits)."""
    raw = secrets.token_bytes(RECOVERY_BYTES)
    encoded = _b32(raw)  # 32 chars for 20 bytes
    groups = [encoded[i : i + RECOVERY_GROUP] for i in range(0, len(encoded), RECOVERY_GROUP)]
    return "-".join(groups)


def normalize_recovery_key(value: str) -> str:
    cleaned = "".join(ch for ch in value.upper() if ch.isalnum())
    return cleaned


def derive_key_from_recovery(recovery_key: str, salt: bytes) -> bytes:
    """Derive wrapping key from recovery key material via HKDF (already high entropy)."""
    raw = _unb32(normalize_recovery_key(recovery_key))
    if len(raw) < 16:
        raise ValueError("invalid recovery key")
    hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=b"password-hub-recovery")
    return hkdf.derive(raw)


def generate_token() -> str:
    """Return a bearer token shown once; 256 bits encoded."""
    return "gph_" + secrets.token_urlsafe(TOKEN_BYTES)


def hash_token(token: str) -> str:
    """Hash a bearer token for storage. Tokens are high-entropy random values."""
    import hashlib

    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def constant_time_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))
