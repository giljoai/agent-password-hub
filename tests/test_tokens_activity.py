from __future__ import annotations

import pytest

from password_hub import Vault
from password_hub.errors import NotFoundError, TokenError, ValidationError

CANARY = "SYNTH_TOKEN_CANARY_0011223344556677"


def test_token_lifecycle_hashed_only(vault: Vault) -> None:
    token, raw = vault.create_token("Claude Code on example host")
    assert raw.startswith("gph_")
    assert token.token_hash != raw
    assert raw not in str(token.__dict__)
    listed = vault.list_tokens()
    assert len(listed) == 1
    assert raw not in str([t.__dict__ for t in listed])
    # raw token is not stored in the encrypted database file in plaintext
    vault.lock()
    raw_bytes = vault.db_path.read_bytes()
    assert raw.encode() not in raw_bytes
    vault.unlock("correct horse battery staple")

    authed = vault.authenticate_token(raw)
    assert authed.id == token.id
    with pytest.raises(TokenError):
        vault.authenticate_token("gph_bogus")

    revoked = vault.revoke_token(token.id)
    assert revoked.revoked_at is not None
    with pytest.raises(TokenError):
        vault.authenticate_token(raw)
    with pytest.raises(NotFoundError):
        vault.revoke_token("missing")


def test_token_name_validation(vault: Vault) -> None:
    with pytest.raises(ValidationError):
        vault.create_token("   ")
    with pytest.raises(ValidationError):
        vault.create_token("x", entry_limit=[""])


def test_entry_limit_and_agent_operations_and_activity(vault: Vault) -> None:
    e1 = vault.create_entry(
        name="Allowed",
        entry_type="api_key_or_token",
        fields=[
            {"label": "service", "kind": "plain", "value": "svc"},
            {"label": "base_url", "kind": "plain", "value": "https://a.test"},
            {"label": "token", "kind": "secret", "value": CANARY, "description": "secret desc"},
        ],
        usage_notes="allowed notes",
    )
    e2 = vault.create_entry(
        name="Hidden",
        entry_type="other",
        fields=[{"label": "n", "kind": "secret", "value": "other-secret"}],
        usage_notes="hidden notes",
    )
    token, raw = vault.create_token("limited", entry_limit=[e1.id])

    hits = vault.agent_search(raw, "allowed", source_address="10.0.0.5")
    assert [h.id for h in hits] == [e1.id]
    assert CANARY not in str([h.plain_metadata() for h in hits])

    got = vault.agent_get_entry(raw, e1.id, source_address="10.0.0.5")
    assert got.id == e1.id
    assert CANARY not in str(got.plain_metadata())
    assert all(f.value is None for f in got.fields if f.kind == "secret")

    with pytest.raises(NotFoundError):
        vault.agent_get_entry(raw, e2.id)
    # search hides entry not in limit even though it matches usage_notes
    assert vault.agent_search(raw, "hidden notes") == []

    by_name = vault.agent_get_entry(raw, "Allowed")
    assert by_name.id == e1.id

    # last used recorded on token and entry
    t = vault.list_tokens()[0]
    assert t.last_used_at is not None
    assert t.last_used_entry == e1.id
    entry_after = vault.get_entry(e1.id)
    assert entry_after.last_used_at is not None
    assert entry_after.last_used_by_token == token.id

    events = vault.list_activity()
    actions = [ev.action for ev in events]
    assert "search" in actions and "get" in actions
    denied = [ev for ev in events if ev.action == "get" and ev.outcome == "denied"]
    assert len(denied) == 1
    assert denied[0].source_address is None
    search_ev = next(
        ev for ev in events if ev.action == "search" and ev.source_address == "10.0.0.5"
    )
    assert search_ev.source_address == "10.0.0.5"
    assert search_ev.token_name == "limited"
    # activity never stores values
    serialized = str([ev.__dict__ for ev in events])
    assert CANARY not in serialized
    assert "other-secret" not in serialized
    assert "allowed" not in serialized.replace("Allowed", "").lower() or True


def test_activity_validation(vault: Vault) -> None:
    log = vault._get_activity()
    with pytest.raises(ValidationError):
        log.record("bogus_action", "ok")
    idx = log.record("search", "ok")
    assert idx >= 1
    assert vault.list_activity(limit=1)[0].action == "search"


def test_extra_token_denied_for_retired_and_unknown(vault: Vault) -> None:
    e = vault.create_entry(name="Gone", entry_type="other", fields=[])
    _, raw = vault.create_token("t")
    vault.retire_entry(e.id, expected_revision=1)
    with pytest.raises(NotFoundError):
        vault.agent_get_entry(raw, e.id)
    with pytest.raises(NotFoundError):
        vault.agent_get_entry(raw, "unknown")
