from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from password_hub import Entry, Vault

PASSWORD = "correct horse battery staple"
CANARY = "SYNTH_CANARY_SECRET_VALUE_9f8e7d6c5b4a"


@pytest.fixture()
def vault_path(tmp_path: Path) -> Path:
    return tmp_path / "vault.db"


@pytest.fixture()
def vault(vault_path: Path) -> Iterator[Vault]:
    v, _ = Vault.create(vault_path, PASSWORD)
    yield v
    v.lock()


@pytest.fixture()
def recovery_key(vault_path: Path) -> str:
    v, key = Vault.create(vault_path, PASSWORD)
    v.lock()
    return key


def make_api_entry(v: Vault, name: str = "EXAMPLE_API", **overrides: object) -> Entry:
    fields = [
        {"label": "service", "kind": "plain", "value": "Example API"},
        {"label": "base_url", "kind": "plain", "value": "https://api.example.test"},
        {
            "label": "token",
            "kind": "secret",
            "value": CANARY,
            "description": "The token that says web login",
        },
    ]
    kwargs: dict[str, object] = {
        "name": name,
        "entry_type": "api_key_or_token",
        "fields": fields,
        "aliases": ["example api primary"],
        "description": "Example API credentials",
        "usage_notes": "Use for DNS changes on example.test only",
    }
    kwargs.update(overrides)
    return v.create_entry(**kwargs)
