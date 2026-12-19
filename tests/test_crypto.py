from __future__ import annotations

import pytest
from cryptography.exceptions import InvalidTag

from password_hub import crypto


def test_derive_key_deterministic_and_salted() -> None:
    salt = b"0123456789abcdef"
    k1 = crypto.derive_key("password", salt)
    k2 = crypto.derive_key("password", salt)
    k3 = crypto.derive_key("password", b"fedcba9876543210")
    assert k1 == k2
    assert k1 != k3
    assert len(k1) == 32


def test_derive_key_rejects_empty_password() -> None:
    with pytest.raises(ValueError):
        crypto.derive_key("", b"0123456789abcdef")


def test_encrypt_decrypt_roundtrip_and_aad() -> None:
    key = crypto.random_db_key()
    blob = crypto.encrypt(key, b"hello world", b"aad")
    assert blob != b"hello world"
    assert crypto.decrypt(key, blob, b"aad") == b"hello world"
    with pytest.raises(InvalidTag):
        crypto.decrypt(key, blob, b"wrong")
    with pytest.raises(InvalidTag):
        crypto.decrypt(crypto.random_db_key(), blob, b"aad")


def test_wrap_unwrap_key() -> None:
    wrapping = crypto.random_db_key()
    raw = crypto.random_db_key()
    wrapped = crypto.wrap_key(wrapping, raw, b"ctx")
    assert wrapped != raw
    assert crypto.unwrap_key(wrapping, wrapped, b"ctx") == raw
    with pytest.raises(ValueError):
        crypto.decrypt(wrapping, b"short")


def test_recovery_key_format_and_derivation() -> None:
    key = crypto.generate_recovery_key()
    groups = key.split("-")
    assert len(groups) == 8
    assert all(len(g) == 4 for g in groups)
    raw = crypto._unb32(crypto.normalize_recovery_key(key))
    assert len(raw) * 8 >= 128
    salt = b"0123456789abcdef"
    d1 = crypto.derive_key_from_recovery(key, salt)
    d2 = crypto.derive_key_from_recovery(key.lower().replace("-", " "), salt)
    assert d1 == d2
    with pytest.raises(ValueError):
        crypto.derive_key_from_recovery("short", salt)


def test_tokens_hash_and_compare() -> None:
    token = crypto.generate_token()
    assert token.startswith("gph_")
    h = crypto.hash_token(token)
    assert h != token
    assert len(h) == 64
    assert crypto.hash_token(token) == h
    assert crypto.constant_time_equals(token, token)
    assert not crypto.constant_time_equals(token, token + "x")
