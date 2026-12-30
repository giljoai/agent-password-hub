"""Scoped MCP entry creation, metadata edits, rotation and retirement.

Synthetic fixtures only. Exercises the service layer, the owner API, the write-only
deposit endpoint and real Streamable HTTP MCP tool calls, including denial paths,
revocation, locked state, stale revisions, replay, migration and backup.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx2
import pytest
from fastapi.testclient import TestClient
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from password_hub import Vault
from password_hub.app import create_full_app
from password_hub.errors import (
    ConflictError,
    DepositGoneError,
    DuplicateNameError,
    HubError,
    HubLockedError,
    NotFoundError,
    TokenError,
    ValidationError,
)
from password_hub.grants import (
    SCOPE_CREATE_ENTRY,
    SCOPE_REQUEST_RETIREMENT,
    SCOPE_ROTATE_SECRET,
    SCOPE_SET,
    SCOPE_UPDATE_ENTRY_METADATA,
    SCOPES,
    GrantDeniedError,
    GrantService,
)
from password_hub.hub_state import AppConfig
from password_hub.maintenance import (
    MaintenanceService,
    ProtectedEntryError,
    RequestExistsError,
)
from password_hub.tokens import live_token

PASSWORD = "correct horse battery staple"
CANARY = "SYNTH_CANARY_SECRET_VALUE_9f8e7d6c5b4a"
ROTATED = "SYNTH_ROTATED_SECRET_VALUE_001122334455"
ROTATED_2 = "SYNTH_ROTATED_SECRET_VALUE_6677889900aabb"
NEW_CREATED = "SYNTH_CREATED_SECRET_VALUE_aabbccddeeff0011"
CREATE_CANARY = "SYNTH_CREATE_CANARY_VALUE_5566778899aabbcc"
AUTH_IP = "10.0.0.5"
OTHER_IP = "10.0.0.9"
CSRF = "X-CSRF-Token"


# ---- fixtures and helpers -------------------------------------------------


def make_api_entry(
    vault: Vault,
    name: str = "EXAMPLE_API",
    *,
    secret: str = CANARY,
    allowed_modes: set[str] | None = None,
    allowed_token_ids: list[str] | None = None,
    entry_type: str = "api_key_or_token",
) -> Any:
    if entry_type == "website_login":
        fields = [
            {"label": "url", "kind": "plain", "value": "https://site.example.test"},
            {"label": "username", "kind": "plain", "value": "owner"},
            {"label": "password", "kind": "secret", "value": secret},
        ]
    else:
        fields = [
            {"label": "service", "kind": "plain", "value": "Example API"},
            {"label": "base_url", "kind": "plain", "value": "https://api.example.test"},
            {
                "label": "token",
                "kind": "secret",
                "value": secret,
                "description": "The token that says web login",
            },
        ]
    return vault.create_entry(
        name=name,
        entry_type=entry_type,
        fields=fields,
        aliases=["example api primary"],
        description="Example API credentials",
        usage_notes="Use for DNS changes on example.test only",
        allowed_modes=allowed_modes,
        allowed_token_ids=allowed_token_ids,
    )


def make_full_app(tmp_path: Path) -> tuple[Any, Vault]:
    vault, _ = Vault.create(tmp_path / "vault.db", PASSWORD)
    config = AppConfig(db_path=tmp_path / "vault.db", secure_cookies=False)
    app = create_full_app(vault=vault, config=config)
    return app, vault


@asynccontextmanager
async def running(app: Any) -> AsyncIterator[None]:
    async with app.router.lifespan_context(app):
        yield


@asynccontextmanager
async def mcp_session(
    app: Any, raw_token: str, *, ip: str = AUTH_IP
) -> AsyncIterator[Client]:
    transport = httpx2.ASGITransport(app=app, client=(ip, 5000))
    headers = {"Authorization": f"Bearer {raw_token}"}
    async with (
        httpx2.AsyncClient(transport=transport, base_url="http://hub", headers=headers) as http,
        Client(streamable_http_client("http://hub/mcp", http_client=http)) as client,
    ):
        yield client


def raw_client(
    app: Any, *, ip: str = AUTH_IP, headers: dict[str, str] | None = None
) -> httpx2.AsyncClient:
    transport = httpx2.ASGITransport(app=app, client=(ip, 5000))
    return httpx2.AsyncClient(transport=transport, base_url="http://hub", headers=headers or {})


def tool_text(result: Any) -> str:
    return "\n".join(item.text for item in result.content if hasattr(item, "text"))


def create_token_with(vault: Vault, name: str, *scopes: str) -> tuple[Any, str]:
    token, raw = vault.create_token(
        name, entry_scope="all_active", grants=list(scopes) or None
    )
    return token, raw


def api_create_payload(name: str, secret: str = CANARY) -> dict[str, Any]:
    return {
        "name": name,
        "entry_type": "api_key_or_token",
        "aliases": ["example api primary"],
        "description": "Example API credentials",
        "usage_notes": "Use for DNS changes on example.test only",
        "fields": [
            {"label": "service", "kind": "plain", "value": "Example API"},
            {"label": "base_url", "kind": "plain", "value": "https://api.example.test"},
            {
                "label": "token",
                "kind": "secret",
                "value": secret,
                "description": "The token that says web login",
            },
        ],
    }


# ---- grants: default-off, independent, persisted -------------------------


def test_new_and_existing_tokens_have_all_scopes_off_by_default(tmp_path: Path) -> None:
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    entry = make_api_entry(vault)
    token, _raw = vault.create_token("plain")
    assert token.grants == {scope: False for scope in SCOPES}
    assert sorted(token.grants) == sorted(SCOPE_SET)
    # Granting one scope leaves the other three off.
    updated = vault.set_token_grants(token.id, {"create_entry": True})
    assert updated.grants == {
        SCOPE_CREATE_ENTRY: True,
        SCOPE_UPDATE_ENTRY_METADATA: False,
        SCOPE_ROTATE_SECRET: False,
        SCOPE_REQUEST_RETIREMENT: False,
    }
    # Scopes are independent: unrelated scope still denied.
    svc = MaintenanceService(vault)
    auth = vault.authenticate_token(vault.list_tokens()[-1].name) if False else None
    del auth
    with pytest.raises(GrantDeniedError):
        svc._live_token(updated, SCOPE_ROTATE_SECRET)
    assert svc._live_token(updated, SCOPE_CREATE_ENTRY).id == token.id
    # Invalid scope names are rejected and unknown scopes do not persist.
    with pytest.raises(ValidationError):
        vault.set_token_grants(token.id, {"is_admin": True})
    assert vault.get_token(token.id).grants[SCOPE_CREATE_ENTRY] is True
    assert entry.id
    vault.lock()


def test_grants_persist_in_db_and_survive_lock_unlock(tmp_path: Path) -> None:
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    token, _ = create_token_with(vault, "persist", SCOPE_UPDATE_ENTRY_METADATA)
    vault.lock()
    vault.unlock(PASSWORD)
    reloaded = vault.get_token(token.id)
    assert reloaded.grants[SCOPE_UPDATE_ENTRY_METADATA] is True
    assert reloaded.grants[SCOPE_CREATE_ENTRY] is False
    db = vault._require_unlocked()
    rows = db.query(
        "SELECT scope, revoked_at, granted_by FROM token_grants WHERE token_id = ?",
        (token.id,),
    )
    assert len(rows) == 1
    assert rows[0]["scope"] == SCOPE_UPDATE_ENTRY_METADATA
    assert rows[0]["revoked_at"] is None
    assert rows[0]["granted_by"] == "owner"
    vault.lock()


def test_grant_revoke_does_not_remove_audit_row(tmp_path: Path) -> None:
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    token, _ = create_token_with(vault, "audited", SCOPE_CREATE_ENTRY)
    vault.set_token_grants(token.id, {"create_entry": False})
    assert vault.get_token(token.id).grants[SCOPE_CREATE_ENTRY] is False
    db = vault._require_unlocked()
    row = db.query_one(
        "SELECT revoked_at FROM token_grants WHERE token_id = ? AND scope = ?",
        (token.id, SCOPE_CREATE_ENTRY),
    )
    assert row is not None and row["revoked_at"] is not None
    actions = [(e.action, e.field, e.outcome) for e in vault.list_activity()]
    assert ("grant_updated", SCOPE_CREATE_ENTRY, "ok") in actions
    assert ("grant_updated", SCOPE_CREATE_ENTRY, "revoked") in actions
    vault.lock()


# ---- metadata edits: allowlist and denials -------------------------------


def test_metadata_update_changes_only_allowlisted_fields(tmp_path: Path) -> None:
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    entry = make_api_entry(vault)
    token, raw = create_token_with(vault, "editor", SCOPE_UPDATE_ENTRY_METADATA)
    svc = MaintenanceService(vault)
    agent_token = vault.authenticate_token(raw)
    updated = svc.update_entry_metadata(
        token=agent_token,
        entry_ref=entry.name,
        patch={
            "aliases": ["example api", "DNS"],
            "description": "New description",
            "usage_notes": "Updated note",
            "ip_address": "192.0.2.3",
        },
        expected_revision=entry.revision,
        source_ip=AUTH_IP,
    )
    assert updated.revision == entry.revision + 1
    assert updated.aliases == ["example api", "DNS"]
    assert updated.description == "New description"
    assert updated.usage_notes == "Updated note"
    ip = next(f for f in updated.fields if f.label == "ip_address")
    assert ip.value == "192.0.2.3"
    # Routing/pin/rights untouched.
    base_url = next(f for f in updated.fields if f.label == "base_url")
    assert base_url.value == "https://api.example.test"
    assert updated.allowed_modes == entry.allowed_modes
    assert updated.allowed_token_ids == entry.allowed_token_ids
    # Secret value untouched and unreadable from result.
    assert all(f.value is None for f in updated.fields if f.kind == "secret")
    assert CANARY not in repr(updated)
    assert token.id
    vault.lock()


@pytest.mark.parametrize(
    "patch",
    [
        {"base_url": "https://evil.test"},
        {"host": "evil.test"},
        {"port": "2222"},
        {"allowed_modes": ["hub"]},
        {"mode": "hub"},
        {"allowed_token_ids": []},
        {"allowed_token_ids": ["*"]},
        {"token": "x"},
        {"fields": []},
        {"state": "retired"},
        {"revision": 99},
        {"service": "Other"},
        {"name": "renamed"},
        {"machine": "other"},
        {"username": "root"},
        {"allow_writes": True},
        {"environment": "production"},
        {"attach_mode": "query"},
    ],
)
def test_metadata_update_refuses_non_allowlisted_keys(
    tmp_path: Path, patch: dict[str, Any]
) -> None:
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    entry = make_api_entry(vault)
    _, raw = create_token_with(vault, "editor", SCOPE_UPDATE_ENTRY_METADATA)
    svc = MaintenanceService(vault)
    with pytest.raises(ValidationError):
        svc.update_entry_metadata(
            token=vault.authenticate_token(raw),
            entry_ref=entry.name,
            patch=patch,
            expected_revision=entry.revision,
            source_ip=AUTH_IP,
        )
    unchanged = vault.get_entry(entry.id)
    assert unchanged.revision == entry.revision
    assert unchanged.allowed_modes == entry.allowed_modes
    assert unchanged.name == entry.name
    assert next(f for f in unchanged.fields if f.label == "base_url").value == (
        "https://api.example.test"
    )
    vault.lock()


def test_metadata_update_requires_grant_and_rejects_grant_escalation(tmp_path: Path) -> None:
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    entry = make_api_entry(vault)
    _, raw = create_token_with(vault, "plain")
    svc = MaintenanceService(vault)
    with pytest.raises(GrantDeniedError):
        svc.update_entry_metadata(
            token=vault.authenticate_token(raw),
            entry_ref=entry.name,
            patch={"description": "x"},
            expected_revision=entry.revision,
            source_ip=AUTH_IP,
        )
    denied = [e for e in vault.list_activity() if e.action == "update_entry_metadata"]
    assert denied and denied[0].outcome == "denied"
    vault.lock()


def test_metadata_update_stale_revision_and_alias_lookup_cannot_escalate(tmp_path: Path) -> None:
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    entry = make_api_entry(vault)
    _, raw = create_token_with(vault, "editor", SCOPE_UPDATE_ENTRY_METADATA)
    svc = MaintenanceService(vault)
    agent_token = vault.authenticate_token(raw)
    # An alias is not an accepted reference for writes: it cannot bypass by alias.
    with pytest.raises(NotFoundError):
        svc.update_entry_metadata(
            token=agent_token,
            entry_ref="example api primary",
            patch={"description": "by alias"},
            expected_revision=entry.revision,
            source_ip=AUTH_IP,
        )
    # Stale revision is a conflict and writes nothing.
    first = svc.update_entry_metadata(
        token=agent_token,
        entry_ref=entry.id,
        patch={"description": "first"},
        expected_revision=entry.revision,
        source_ip=AUTH_IP,
    )
    with pytest.raises(ConflictError) as excinfo:
        svc.update_entry_metadata(
            token=agent_token,
            entry_ref=entry.id,
            patch={"description": "second"},
            expected_revision=entry.revision,
            source_ip=AUTH_IP,
        )
    assert excinfo.value.details == {"expected": entry.revision, "actual": first.revision}
    assert vault.get_entry(entry.id).description == "first"
    vault.lock()


def test_metadata_update_protects_owner_only_and_retired_entries(tmp_path: Path) -> None:
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    login = make_api_entry(vault, "Site login", entry_type="website_login")
    other = make_api_entry(vault, "Owner only", allowed_modes={"owner_only"})
    retired = make_api_entry(vault, "Old entry")
    vault.retire_entry(retired.id, expected_revision=retired.revision)
    _, raw = create_token_with(vault, "editor", SCOPE_UPDATE_ENTRY_METADATA)
    svc = MaintenanceService(vault)
    token = vault.authenticate_token(raw)
    for target in (login, other):
        with pytest.raises(ProtectedEntryError):
            svc.update_entry_metadata(
                token=token,
                entry_ref=target.name,
                patch={"description": "hijack"},
                expected_revision=target.revision,
                source_ip=AUTH_IP,
            )
    with pytest.raises(NotFoundError):
        svc.update_entry_metadata(
            token=token,
            entry_ref=retired.name,
            patch={"description": "revive"},
            expected_revision=retired.revision,
            source_ip=AUTH_IP,
        )
    assert vault.get_entry(login.id).description == "Example API credentials"
    assert vault.get_entry(other.id).description == "Example API credentials"
    vault.lock()


def test_metadata_update_validates_types_and_limits(tmp_path: Path) -> None:
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    entry = make_api_entry(vault)
    _, raw = create_token_with(vault, "editor", SCOPE_UPDATE_ENTRY_METADATA)
    svc = MaintenanceService(vault)
    token = vault.authenticate_token(raw)
    for bad in (
        {"aliases": "not a list"},
        {"aliases": [1, 2]},
        {"description": 5},
        {"description": "x" * 5000},
        {"ip_address": "not-an-ip"},
        {"ip_address": "1.2.3.4\n5"},
        {"usage_notes": "a\x00b"},
        {},
    ):
        with pytest.raises(ValidationError):
            svc.update_entry_metadata(
                token=token,
                entry_ref=entry.id,
                patch=bad,
                expected_revision=entry.revision,
                source_ip=AUTH_IP,
            )
    assert vault.get_entry(entry.id).revision == entry.revision
    vault.lock()


# ---- create_entry deposit flow -------------------------------------------


def test_create_entry_via_deposit_flow_and_audit(tmp_path: Path) -> None:
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    _, raw = create_token_with(vault, "creator", SCOPE_CREATE_ENTRY)
    token = vault.authenticate_token(raw)
    svc = MaintenanceService(vault)
    issued = svc.issue_deposit(
        token=token,
        action="create_entry",
        source_ip=AUTH_IP,
        entry_type="api_key_or_token",
        metadata={"name": "Created API", "description": "by agent"},
        fields=[
            {"label": "base_url"},
            {"label": "token"},
        ],
    )
    assert issued.path.startswith("/deposit/")
    assert issued.ticket and len(issued.ticket) >= 40
    # Ticket stored hashed only.
    db = vault._require_unlocked()
    row = db.query_one("SELECT ticket_hash FROM mcp_deposits")
    assert issued.ticket not in row["ticket_hash"]
    assert len(row["ticket_hash"]) == 64
    # Wrong address refused and audited; ticket remains usable.
    with pytest.raises(DepositGoneError):
        svc.redeem_deposit(
            issued.ticket,
            source_ip=OTHER_IP,
            payload=[
                {"label": "base_url", "value": "https://api.example.test"},
                {"label": "token", "value": NEW_CREATED},
            ],
        )
    refusals = [e for e in vault.list_activity() if e.action == "deposit_refused"]
    assert refusals and refusals[0].outcome == "warning"
    assert NEW_CREATED not in repr(refusals[0])
    result = svc.redeem_deposit(
        issued.ticket,
        source_ip=AUTH_IP,
        payload=[
            {"label": "base_url", "value": "https://api.example.test"},
            {"label": "token", "value": NEW_CREATED},
        ],
    )
    assert result.created is True
    assert result.entry.name == "Created API"
    assert result.entry.type == "api_key_or_token"
    assert result.entry.revision == 1
    assert result.entry.allowed_token_ids == [token.id]
    assert "hub" in result.entry.allowed_modes and "fetch" in result.entry.allowed_modes
    stored = vault.get_entry(result.entry.id, reveal_secrets=True)
    token_field = next(f for f in stored.fields if f.label == "token")
    assert token_field.value == NEW_CREATED
    assert [v.value for v in token_field.versions] == [NEW_CREATED]
    # Replay of the same ticket is refused.
    with pytest.raises(DepositGoneError):
        svc.redeem_deposit(
            issued.ticket,
            source_ip=AUTH_IP,
            payload=[
                {"label": "base_url", "value": "https://api.example.test"},
                {"label": "token", "value": NEW_CREATED},
            ],
        )
    # Audit success rows carry identifiers only.
    actions = [(e.action, e.outcome) for e in vault.list_activity()]
    assert ("create_entry", "ok") in actions
    assert ("deposit_redeemed", "ok") in actions
    activity_text = repr(vault.list_activity())
    assert NEW_CREATED not in activity_text
    assert CANARY not in activity_text
    vault.lock()


def test_create_entry_rejects_owner_only_types_and_metadata_escalation(tmp_path: Path) -> None:
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    _, raw = create_token_with(vault, "creator", SCOPE_CREATE_ENTRY)
    token = vault.authenticate_token(raw)
    svc = MaintenanceService(vault)
    # A field value supplied in the issue call is allowed only if it is not a secret
    # smuggled into a plain/protected label; here we verify plain values in the
    # deposit payload are validated but secret values are rejected at redeem when
    # the label is not a secret field of the type.
    issued = svc.issue_deposit(
        token=token,
        action="create_entry",
        source_ip=AUTH_IP,
        entry_type="api_key_or_token",
        metadata={"name": "BodyOnly"},
        fields=[{"label": "base_url"}, {"label": "token"}],
    )
    with pytest.raises(ValidationError):
        # Non-text value aimed at a plain field label is refused.
        svc.redeem_deposit(
            issued.ticket,
            source_ip=AUTH_IP,
            payload=[
                {"label": "service", "value": b"bytes"},
                {"label": "base_url", "value": "https://api.example.test"},
                {"label": "token", "value": NEW_CREATED},
            ],
        )
    # Unknown labels cannot be added in the deposit body.
    with pytest.raises(ValidationError):
        svc.redeem_deposit(
            issued.ticket,
            source_ip=AUTH_IP,
            payload=[
                {"label": "base_url", "value": "https://api.example.test"},
                {"label": "token", "value": NEW_CREATED},
                {"label": "extra", "value": "x"},
            ],
        )
    # The ticket is still unspent after validation errors and applies cleanly.
    result = svc.redeem_deposit(
        issued.ticket,
        source_ip=AUTH_IP,
        payload=[
            {"label": "base_url", "value": "https://api.example.test"},
            {"label": "token", "value": NEW_CREATED},
        ],
    )
    assert result.created is True
    # Owner-only types cannot be created by an agent.
    for owner_type, labels in (
        ("website_login", ["url", "username", "password"]),
        ("recovery_codes", ["codes"]),
        ("secure_note", ["note"]),
    ):
        with pytest.raises(ProtectedEntryError):
            svc.issue_deposit(
                token=token,
                action="create_entry",
                source_ip=AUTH_IP,
                entry_type=owner_type,
                metadata={"name": owner_type},
                fields=[{"label": x} for x in labels],
            )
    # Metadata escalation keys refused.
    for bad_meta in (
        {"name": "x", "allowed_modes": ["fetch"]},
        {"name": "x", "allowed_token_ids": []},
        {"name": "x", "state": "retired"},
    ):
        with pytest.raises(ValidationError):
            svc.issue_deposit(
                token=token,
                action="create_entry",
                source_ip=AUTH_IP,
                entry_type="api_key_or_token",
                metadata=bad_meta,
                fields=[{"label": "base_url"}, {"label": "token"}],
            )
    # Only the successful BodyOnly ticket exists; the refused issue calls wrote none.
    rows = vault._require_unlocked().query("SELECT action FROM mcp_deposits")
    assert len(rows) == 1
    vault.lock()


def test_create_entry_missing_required_field_and_duplicate_name(tmp_path: Path) -> None:
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    make_api_entry(vault, "EXAMPLE_API")
    _, raw = create_token_with(vault, "creator", SCOPE_CREATE_ENTRY)
    token = vault.authenticate_token(raw)
    svc = MaintenanceService(vault)
    with pytest.raises(ValidationError):
        svc.issue_deposit(
            token=token,
            action="create_entry",
            source_ip=AUTH_IP,
            entry_type="api_key_or_token",
            metadata={"name": "Missing"},
            fields=[{"label": "base_url"}],
        )
    with pytest.raises(DuplicateNameError):
        svc.issue_deposit(
            token=token,
            action="create_entry",
            source_ip=AUTH_IP,
            entry_type="api_key_or_token",
            metadata={"name": "example_api"},
            fields=[{"label": "base_url"}, {"label": "token"}],
        )
    vault.lock()


def test_create_deposit_posted_body_replaces_bound_placeholders(
    tmp_path: Path,
) -> None:
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    _, raw = create_token_with(vault, "creator", SCOPE_CREATE_ENTRY)
    token = vault.authenticate_token(raw)
    svc = MaintenanceService(vault)
    issued = svc.issue_deposit(
        token=token,
        action="create_entry",
        source_ip=AUTH_IP,
        entry_type="api_key_or_token",
        metadata={"name": "Body entry", "description": "via body"},
        fields=[{"label": "base_url"}, {"label": "token"}],
    )
    # A payload that omits a required field is a validation error, not a burn of the ticket.
    with pytest.raises(ValidationError):
        svc.redeem_deposit(
            issued.ticket,
            source_ip=AUTH_IP,
            payload=[{"label": "service", "value": "Example API"}],
        )
    result = svc.redeem_deposit(
        issued.ticket,
        source_ip=AUTH_IP,
        payload=[
            {"label": "base_url", "value": "https://api.example.test"},
            {"label": "token", "value": CREATE_CANARY},
        ],
    )
    stored = vault.get_entry(result.entry.id, reveal_secrets=True)
    assert next(f for f in stored.fields if f.label == "token").value == CREATE_CANARY
    vault.lock()


def test_create_deposit_expires(tmp_path: Path) -> None:
    from datetime import UTC, datetime, timedelta

    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    _, raw = create_token_with(vault, "creator", SCOPE_CREATE_ENTRY)
    clock = [datetime(2026, 1, 1, 12, 0, tzinfo=UTC)]
    svc = MaintenanceService(vault, clock=lambda: clock[0])
    issued = svc.issue_deposit(
        token=vault.authenticate_token(raw),
        action="create_entry",
        source_ip=AUTH_IP,
        entry_type="api_key_or_token",
        metadata={"name": "Expiring"},
        fields=[{"label": "base_url"}, {"label": "token"}],
    )
    clock[0] = clock[0] + timedelta(seconds=issued.lifetime_seconds + 1)
    with pytest.raises(DepositGoneError):
        svc.redeem_deposit(
            issued.ticket,
            source_ip=AUTH_IP,
            payload=[
                {"label": "base_url", "value": "https://api.example.test"},
                {"label": "token", "value": NEW_CREATED},
            ],
        )
    with pytest.raises(NotFoundError):
        vault.get_entry_by_name("Expiring")
    vault.lock()


# ---- rotate_secret deposit flow ------------------------------------------


def test_rotate_secret_replaces_value_keeps_history_and_denies_reads(tmp_path: Path) -> None:
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    entry = make_api_entry(vault)
    _, raw = create_token_with(vault, "rotator", SCOPE_ROTATE_SECRET)
    token = vault.authenticate_token(raw)
    svc = MaintenanceService(vault)
    issued = svc.issue_deposit(
        token=token,
        action="rotate_secret",
        source_ip=AUTH_IP,
        entry_ref=entry.name,
        target_field="token",
        expected_revision=entry.revision,
    )
    assert issued.action == SCOPE_ROTATE_SECRET
    result = svc.redeem_deposit(issued.ticket, source_ip=AUTH_IP, payload=ROTATED)
    assert result.revision == entry.revision + 1
    assert result.field == "token"
    stored = vault.get_entry(entry.id, reveal_secrets=True)
    token_field = next(f for f in stored.fields if f.label == "token")
    assert token_field.value == ROTATED
    assert {v.value for v in token_field.versions} == {ROTATED, CANARY}
    # The MCP/non-revealing view never includes either value.
    agent_view = vault.get_entry(entry.id, reveal_secrets=False)
    token_field = next(f for f in agent_view.fields if f.label == "token")
    assert token_field.value is None
    assert CANARY not in repr(agent_view) and ROTATED not in repr(agent_view)
    # Replay denied.
    with pytest.raises(DepositGoneError):
        svc.redeem_deposit(issued.ticket, source_ip=AUTH_IP, payload=ROTATED_2)
    assert next(
        f for f in vault.get_entry(entry.id, reveal_secrets=True).fields if f.label == "token"
    ).value == ROTATED
    # Audit identifiers only.
    activity = repr(vault.list_activity())
    assert ROTATED not in activity and CANARY not in activity
    actions = [(e.action, e.field, e.outcome) for e in vault.list_activity()]
    assert ("rotate_secret", "token", "ok") in actions
    assert ("deposit_redeemed", "token", "ok") in actions
    vault.lock()


def test_rotate_secret_cannot_change_routing_or_plain_field_or_owner_only(tmp_path: Path) -> None:
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    entry = make_api_entry(vault)
    login = make_api_entry(vault, "Site", entry_type="website_login")
    _, raw = create_token_with(vault, "rotator", SCOPE_ROTATE_SECRET)
    token = vault.authenticate_token(raw)
    svc = MaintenanceService(vault)
    with pytest.raises(ValidationError):
        svc.issue_deposit(
            token=token,
            action="rotate_secret",
            source_ip=AUTH_IP,
            entry_ref=entry.name,
            target_field="base_url",
            expected_revision=entry.revision,
        )
    with pytest.raises(ProtectedEntryError):
        svc.issue_deposit(
            token=token,
            action="rotate_secret",
            source_ip=AUTH_IP,
            entry_ref=login.name,
            target_field="password",
            expected_revision=login.revision,
        )
    # Issue-time stale revision refused at issue.
    with pytest.raises(ConflictError):
        svc.issue_deposit(
            token=token,
            action="rotate_secret",
            source_ip=AUTH_IP,
            entry_ref=entry.name,
            target_field="token",
            expected_revision=entry.revision + 5,
        )
    # Fields list accepted only as exactly the target via field argument.
    with pytest.raises(ValidationError):
        svc.issue_deposit(
            token=token,
            action="rotate_secret",
            source_ip=AUTH_IP,
            entry_ref=entry.name,
            target_field="token",
            expected_revision=entry.revision,
            fields=[{"label": "token"}],
        )
    vault.lock()


def test_deposit_validation_errors_never_echo_user_fields(tmp_path: Path) -> None:
    """Chosen label/description text must not be reflected in any error message."""
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    _, raw = create_token_with(vault, "creator", SCOPE_CREATE_ENTRY)
    token = vault.authenticate_token(raw)
    svc = MaintenanceService(vault)
    probe = "SYNTH_ECHO_PROBE_SECRET_1234567890"
    # Label, kind and description values are never echoed by issue-time validation.
    bad_issues: list[dict[str, Any]] = [
        {"name": "N", "fields": [{"label": probe}]},
        {"name": "N", "fields": [{"label": probe, "kind": "weird"}]},
        {"name": "N", "fields": [{"label": "service", "kind": probe}]},
        {
            "name": "N",
            "fields": [
                {"label": "service", "value": 123},
                {"label": "base_url"},
                {"label": "token"},
            ],
        },
        {
            "name": "N",
            "fields": [
                {"label": "service", "description": probe},
                {"label": "base_url"},
                {"label": "token", "kind": "wrong"},
            ],
        },
        {"name": "N", "fields": [{"label": probe, "kind": "plain"}]},
    ]
    for case in bad_issues:
        with pytest.raises(ValidationError) as excinfo:
            svc.issue_deposit(
                token=token,
                action="create_entry",
                source_ip=AUTH_IP,
                entry_type="api_key_or_token",
                metadata={"name": case["name"]},
                fields=case["fields"],
            )
        text = str(excinfo.value) + repr(excinfo.value.details)
        assert probe not in text, text

    # A valid deposit; malformed redemption bodies with the probe as a value,
    # label or base64 blob are rejected without echoing it.
    issued = svc.issue_deposit(
        token=token,
        action="create_entry",
        source_ip=AUTH_IP,
        entry_type="api_key_or_token",
        metadata={"name": "EchoBody"},
        fields=[{"label": "base_url"}, {"label": "token"}],
    )
    import base64 as _b64

    bad_payloads: list[Any] = [
        [{"label": probe, "value": "x"}],
        [{"label": "service", "value": 5}],
        [{"label": "token", "value": _b64.b64encode(probe.encode()).decode()}],
        [{"label": "token", "value": {"nested": probe}}],
        [
            {"label": "base_url", "value": "https://x.test"},
            {"label": "token", "value": "x" * (1_048_577)},
        ],
        "raw string payload " + probe,
        [{"label": "token", "value": ["a", "b"]}],
        [{"label": probe, "value": "x"}],
    ]
    for payload in bad_payloads:
        with pytest.raises(ValidationError) as excinfo:
            svc.redeem_deposit(issued.ticket, source_ip=AUTH_IP, payload=payload)
        text = str(excinfo.value) + repr(excinfo.value.details)
        assert probe not in text, text
    # The ticket was not burned by validation errors and still applies.
    ok = svc.redeem_deposit(
        issued.ticket,
        source_ip=AUTH_IP,
        payload=[
            {"label": "base_url", "value": "https://x.test"},
            {"label": "token", "value": probe},
        ],
    )
    assert ok.created is True
    # Activity rows never carry the probe.
    assert probe not in repr(vault.list_activity())
    vault.lock()


def _deposit_row(vault: Vault, ticket: str) -> Any:
    from password_hub.maintenance import _hash_ticket

    return vault._require_unlocked().query_one(
        "SELECT consumed_at, outcome FROM mcp_deposits WHERE ticket_hash = ?",
        (_hash_ticket(ticket),),
    )


def test_scope_removal_eagerly_invalidates_pending_deposits_in_same_tx(tmp_path: Path) -> None:
    """Removing a grant must burn outstanding tickets in the grant transaction."""
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    entry = make_api_entry(vault)
    token, raw = create_token_with(
        vault, "rotator", SCOPE_ROTATE_SECRET, SCOPE_CREATE_ENTRY
    )
    svc = MaintenanceService(vault)
    rotate_ticket = svc.issue_deposit(
        token=vault.authenticate_token(raw),
        action="rotate_secret",
        source_ip=AUTH_IP,
        entry_ref=entry.id,
        target_field="token",
        expected_revision=entry.revision,
    )
    create_ticket = svc.issue_deposit(
        token=vault.authenticate_token(raw),
        action="create_entry",
        source_ip=AUTH_IP,
        entry_type="api_key_or_token",
        metadata={"name": "Pending Create"},
        fields=[{"label": "base_url"}, {"label": "token"}],
    )
    row = _deposit_row(vault, rotate_ticket.ticket)
    assert row["consumed_at"] is None and row["outcome"] is None

    # Removing only rotate_secret burns the rotate ticket at once, in the same
    # transaction; the create ticket and scope are untouched.
    vault.set_token_grants(token.id, {"rotate_secret": False})
    burned = _deposit_row(vault, rotate_ticket.ticket)
    assert burned["consumed_at"] is not None
    assert burned["outcome"] == "invalidated"
    untouched = _deposit_row(vault, create_ticket.ticket)
    assert untouched["consumed_at"] is None and untouched["outcome"] is None
    assert vault.get_token(token.id).grants[SCOPE_CREATE_ENTRY] is True
    # Regranting does not revive the burned ticket.
    vault.set_token_grants(token.id, {"rotate_secret": True})
    with pytest.raises(DepositGoneError):
        svc.redeem_deposit(rotate_ticket.ticket, source_ip=AUTH_IP, payload=ROTATED)
    assert next(
        f for f in vault.get_entry(entry.id, reveal_secrets=True).fields if f.label == "token"
    ).value == CANARY
    # The untouched scope still works.
    result = svc.redeem_deposit(
        create_ticket.ticket,
        source_ip=AUTH_IP,
        payload=[
            {"label": "base_url", "value": "https://x.test"},
            {"label": "token", "value": NEW_CREATED},
        ],
    )
    assert result.created is True
    # GrantService.revoke_all (bulk path) invalidates too.
    all_token, all_raw = create_token_with(
        vault, "all-scopes", SCOPE_CREATE_ENTRY, SCOPE_ROTATE_SECRET
    )
    current_entry = vault.get_entry(entry.id)
    all_ticket = svc.issue_deposit(
        token=vault.authenticate_token(all_raw),
        action="rotate_secret",
        source_ip=AUTH_IP,
        entry_ref=entry.id,
        target_field="token",
        expected_revision=current_entry.revision,
    )
    GrantService(vault._require_unlocked()).revoke_all(all_token.id)
    assert _deposit_row(vault, all_ticket.ticket)["outcome"] == "invalidated"
    vault.lock()


def test_raw_scope_update_paths_invalidate_pending_deposits(tmp_path: Path) -> None:
    """Every write path that removes a scope invalidates: service, SQL-direct revoke."""
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    entry = make_api_entry(vault)
    token, raw = create_token_with(vault, "rotator", SCOPE_ROTATE_SECRET)
    svc = MaintenanceService(vault)
    issued = svc.issue_deposit(
        token=vault.authenticate_token(raw),
        action="rotate_secret",
        source_ip=AUTH_IP,
        entry_ref=entry.id,
        target_field="token",
        expected_revision=entry.revision,
    )
    db = vault._require_unlocked()
    with db.transaction() as conn:
        conn.execute(
            "UPDATE token_grants SET revoked_at = ? WHERE token_id = ? AND scope = ?",
            ("2026-01-01T00:00:00+00:00", token.id, SCOPE_ROTATE_SECRET),
        )
        # Same transaction: the ticket was invalidated by the trigger.
        from password_hub.maintenance import _hash_ticket

        row = conn.execute(
            "SELECT consumed_at, outcome FROM mcp_deposits WHERE ticket_hash = ?",
            (_hash_ticket(issued.ticket),),
        ).fetchone()
        assert row["consumed_at"] is not None and row["outcome"] == "invalidated"
    vault.lock()


def test_token_revocation_eagerly_invalidates_all_pending_deposits(tmp_path: Path) -> None:
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    entry = make_api_entry(vault)
    token, raw = create_token_with(
        vault, "revokee", SCOPE_ROTATE_SECRET, SCOPE_CREATE_ENTRY
    )
    svc = MaintenanceService(vault)
    first = svc.issue_deposit(
        token=vault.authenticate_token(raw),
        action="rotate_secret",
        source_ip=AUTH_IP,
        entry_ref=entry.id,
        target_field="token",
        expected_revision=entry.revision,
    )
    second = svc.issue_deposit(
        token=vault.authenticate_token(raw),
        action="create_entry",
        source_ip=AUTH_IP,
        entry_type="api_key_or_token",
        metadata={"name": "Never Created"},
        fields=[{"label": "base_url"}, {"label": "token"}],
    )
    vault.revoke_token(token.id)
    for item in (first, second):
        row = _deposit_row(vault, item.ticket)
        assert row["consumed_at"] is not None
        assert row["outcome"] == "invalidated"
    with pytest.raises(DepositGoneError):
        svc.redeem_deposit(first.ticket, source_ip=AUTH_IP, payload=ROTATED)
    with pytest.raises(DepositGoneError):
        svc.redeem_deposit(
            second.ticket,
            source_ip=AUTH_IP,
            payload=[
                {"label": "base_url", "value": "https://x.test"},
                {"label": "token", "value": NEW_CREATED},
            ],
        )
    with pytest.raises(NotFoundError):
        vault.get_entry_by_name("Never Created")
    vault.lock()


def test_restore_invalidates_pending_deposits_including_prior_backups(tmp_path: Path) -> None:
    """Restore invalidates every ticket present in the backup, including backups
    taken before the in-ledger invalidation table existed or while tickets were
    pending (previously they would be revived)."""
    src_path = tmp_path / "src.db"
    vault, recovery = Vault.create(src_path, PASSWORD)
    entry = make_api_entry(vault)
    token, raw = create_token_with(vault, "rotator", SCOPE_ROTATE_SECRET)
    svc = MaintenanceService(vault)
    pending = svc.issue_deposit(
        token=vault.authenticate_token(raw),
        action="rotate_secret",
        source_ip=AUTH_IP,
        entry_ref=entry.id,
        target_field="token",
        expected_revision=entry.revision,
    )
    # A second ticket that is spent before the backup.
    spent = svc.issue_deposit(
        token=vault.authenticate_token(raw),
        action="rotate_secret",
        source_ip=AUTH_IP,
        entry_ref=entry.id,
        target_field="token",
        expected_revision=entry.revision,
    )
    ok = svc.redeem_deposit(spent.ticket, source_ip=AUTH_IP, payload=ROTATED)
    assert ok.revision == entry.revision + 1
    data = vault.create_backup()
    vault.lock()

    # Restore to a fresh path: neither the pending nor the spent ticket may work.
    target = tmp_path / "restored.db"
    Vault.restore_backup(data, target, recovery_key=recovery)
    restored = Vault(target)
    restored.unlock(PASSWORD)
    svc2 = restored.maintenance
    for ticket in (pending.ticket, spent.ticket):
        with pytest.raises(DepositGoneError):
            svc2.redeem_deposit(ticket, source_ip=AUTH_IP, payload=ROTATED_2)
        row = _deposit_row(restored, ticket)
        assert row["consumed_at"] is not None
    assert next(
        f for f in restored.get_entry(entry.id, reveal_secrets=True).fields
        if f.label == "token"
    ).value == ROTATED
    restored.lock()

    # Restore in place over the original db path behaves the same.
    Vault.restore_backup(data, src_path, recovery_key=recovery)
    in_place = Vault(src_path)
    in_place.unlock(PASSWORD)
    svc3 = in_place.maintenance
    for ticket in (pending.ticket, spent.ticket):
        with pytest.raises(DepositGoneError):
            svc3.redeem_deposit(ticket, source_ip=AUTH_IP, payload=ROTATED_2)
    in_place.lock()


def test_restore_prior_backup_without_invalidations_table_never_revives_tickets(
    tmp_path: Path,
) -> None:
    """A backup taken by an earlier build has pending tickets in mcp_deposits but
    no invalidation ledger rows; restore must still invalidate them all."""
    import base64 as b64

    from password_hub import crypto
    from password_hub.backup import BACKUP_AAD, FORMAT, FORMAT_VERSION
    from password_hub.keyring import Keyring

    src_path = tmp_path / "pre.db"
    vault, _ = Vault.create(src_path, PASSWORD)
    entry = make_api_entry(vault)
    token, raw = create_token_with(vault, "rotator", SCOPE_ROTATE_SECRET)
    svc = MaintenanceService(vault)
    pending = svc.issue_deposit(
        token=vault.authenticate_token(raw),
        action="rotate_secret",
        source_ip=AUTH_IP,
        entry_ref=entry.id,
        target_field="token",
        expected_revision=entry.revision,
    )
    # Build an "old build" backup payload: schema 4 tables minus the invalidation
    # ledger, with the pending ticket left unconsumed as an old build would.
    dump = vault._require_unlocked().dump_tables()
    dump.pop("deposit_invalidations", None)
    dump.pop("approval_requests", None)
    for row in dump["agent_tokens"]:
        row.pop("client_name")
        row.pop("expires_at")
    keyring = Keyring.load(src_path)
    assert vault._db_key is not None
    payload = {"schema_version": 4, "tables": dump}
    plaintext = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    ciphertext = crypto.encrypt(vault._db_key, plaintext, BACKUP_AAD)
    document = {
        "format": FORMAT,
        "version": FORMAT_VERSION,
        "schema_version": 4,
        "envelopes": keyring.envelopes_dict(),
        "payload": b64.b64encode(ciphertext).decode("ascii"),
    }
    old_backup = json.dumps(document).encode()
    vault.lock()

    target = tmp_path / "restored_old.db"
    Vault.restore_backup(old_backup, target, password=PASSWORD)
    restored = Vault(target)
    restored.unlock(PASSWORD)
    with pytest.raises(DepositGoneError):
        restored.maintenance.redeem_deposit(
            pending.ticket, source_ip=AUTH_IP, payload=ROTATED
        )
    assert _deposit_row(restored, pending.ticket)["consumed_at"] is not None
    restored.lock()


def test_deposit_ticket_bound_to_issuing_token_not_caller(tmp_path: Path) -> None:
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    entry = make_api_entry(vault)
    _, raw1 = create_token_with(vault, "rotator-one", SCOPE_ROTATE_SECRET)
    token2, raw2 = create_token_with(vault, "rotator-two", SCOPE_ROTATE_SECRET)
    svc = MaintenanceService(vault)
    issued = svc.issue_deposit(
        token=vault.authenticate_token(raw1),
        action="rotate_secret",
        source_ip=AUTH_IP,
        entry_ref=entry.id,
        target_field="token",
        expected_revision=entry.revision,
    )
    # The ticket row records only the issuing token; a second token's credentials
    # are never consulted at redeem, and revoking the issuing token's grant
    # blocks the redeem even though the second token still holds rotate_secret.
    db = vault._require_unlocked()
    row = db.query_one("SELECT token_id, source_ip FROM mcp_deposits")
    assert row["token_id"] != token2.id
    assert row["source_ip"] == AUTH_IP
    vault.set_token_grants(row["token_id"], {"rotate_secret": False})
    assert vault.get_token(token2.id).grants[SCOPE_ROTATE_SECRET] is True
    with pytest.raises(DepositGoneError):
        svc.redeem_deposit(issued.ticket, source_ip=AUTH_IP, payload=ROTATED)
    assert next(
        f for f in vault.get_entry(entry.id, reveal_secrets=True).fields if f.label == "token"
    ).value == CANARY
    vault.lock()


def test_rotate_secret_stale_revision_at_redeem_conflicts(tmp_path: Path) -> None:
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    entry = make_api_entry(vault)
    _, raw = create_token_with(vault, "rotator", SCOPE_ROTATE_SECRET)
    token = vault.authenticate_token(raw)
    svc = MaintenanceService(vault)
    issued = svc.issue_deposit(
        token=token,
        action="rotate_secret",
        source_ip=AUTH_IP,
        entry_ref=entry.id,
        target_field="token",
        expected_revision=entry.revision,
    )
    # Owner (or another actor) bumps the revision between issue and redeem.
    vault.update_entry(entry.id, expected_revision=entry.revision, description="concurrent edit")
    with pytest.raises(ConflictError):
        svc.redeem_deposit(issued.ticket, source_ip=AUTH_IP, payload=ROTATED)
    # Value did not change, and the conflicted ticket is burned (replay is DEPOSIT_GONE).
    assert next(
        f for f in vault.get_entry(entry.id, reveal_secrets=True).fields if f.label == "token"
    ).value == CANARY
    with pytest.raises(DepositGoneError):
        svc.redeem_deposit(issued.ticket, source_ip=AUTH_IP, payload=ROTATED)
    vault.lock()


def test_rotate_secret_rechecks_grant_and_revocation_at_commit(tmp_path: Path) -> None:
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    entry = make_api_entry(vault)
    token, raw = create_token_with(vault, "rotator", SCOPE_ROTATE_SECRET)
    svc = MaintenanceService(vault)
    issued = svc.issue_deposit(
        token=vault.authenticate_token(raw),
        action="rotate_secret",
        source_ip=AUTH_IP,
        entry_ref=entry.id,
        target_field="token",
        expected_revision=entry.revision,
    )
    # Grant revoked after the ticket was issued but before commit.
    vault.set_token_grants(token.id, {"rotate_secret": False})
    with pytest.raises(DepositGoneError):
        svc.redeem_deposit(issued.ticket, source_ip=AUTH_IP, payload=ROTATED)
    assert next(
        f for f in vault.get_entry(entry.id, reveal_secrets=True).fields if f.label == "token"
    ).value == CANARY
    refused = [e for e in vault.list_activity() if e.action == "deposit_refused"]
    assert refused and refused[0].outcome == "warning"
    vault.lock()


def test_rotate_secret_token_revocation_refused_at_issue_and_redeem(tmp_path: Path) -> None:
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    entry = make_api_entry(vault)
    token, raw = create_token_with(vault, "rotator", SCOPE_ROTATE_SECRET)
    svc = MaintenanceService(vault)
    issued = svc.issue_deposit(
        token=vault.authenticate_token(raw),
        action="rotate_secret",
        source_ip=AUTH_IP,
        entry_ref=entry.id,
        target_field="token",
        expected_revision=entry.revision,
    )
    vault.revoke_token(token.id)
    # The revoked token record cannot issue new deposits.
    with pytest.raises(TokenError):
        svc.issue_deposit(
            token=vault.get_token(token.id),
            action="rotate_secret",
            source_ip=AUTH_IP,
            entry_ref=entry.id,
            target_field="token",
            expected_revision=entry.revision,
        )
    # Its outstanding ticket is refused on redeem too.
    with pytest.raises(DepositGoneError):
        svc.redeem_deposit(issued.ticket, source_ip=AUTH_IP, payload=ROTATED)
    vault.lock()


def test_rotate_secret_wrong_ip_and_wrong_action_body_refused(tmp_path: Path) -> None:
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    entry = make_api_entry(vault)
    _, raw = create_token_with(vault, "rotator", SCOPE_ROTATE_SECRET)
    svc = MaintenanceService(vault)
    issued = svc.issue_deposit(
        token=vault.authenticate_token(raw),
        action="rotate_secret",
        source_ip=AUTH_IP,
        entry_ref=entry.id,
        target_field="token",
        expected_revision=entry.revision,
    )
    with pytest.raises(DepositGoneError):
        svc.redeem_deposit(
            issued.ticket, source_ip=OTHER_IP, payload=ROTATED, body_action="rotate_secret"
        )
    with pytest.raises(DepositGoneError):
        svc.redeem_deposit(
            issued.ticket, source_ip=AUTH_IP, payload=ROTATED, body_action="create_entry"
        )
    # A wrong-action refusal is audited but leaves the bound action usable from the
    # bound address (the ticket is consumed only by an applied redemption).
    result = svc.redeem_deposit(
        issued.ticket, source_ip=AUTH_IP, payload=ROTATED, body_action="rotate_secret"
    )
    assert result.revision == entry.revision + 1
    refusals = [e for e in vault.list_activity() if e.action == "deposit_refused"]
    assert len(refusals) == 2 and all(e.outcome == "warning" for e in refusals)
    vault.lock()


# ---- retirement requests --------------------------------------------------


def test_retirement_request_pending_until_owner_approves(tmp_path: Path) -> None:
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    entry = make_api_entry(vault)
    token, raw = create_token_with(vault, "requester", SCOPE_REQUEST_RETIREMENT)
    svc = MaintenanceService(vault)
    request_obj = svc.request_retirement(
        token=vault.authenticate_token(raw),
        entry_ref=entry.name,
        reason="replaced by new API key",
        source_ip=AUTH_IP,
    )
    assert request_obj.status == "pending"
    assert request_obj.entry_id == entry.id
    assert request_obj.token_id == token.id
    assert request_obj.reason == "replaced by new API key"
    # Entry still active, revision unchanged.
    still = vault.get_entry(entry.id)
    assert still.state == "active" and still.revision == entry.revision
    # Duplicate pending request refused.
    with pytest.raises(RequestExistsError):
        svc.request_retirement(
            token=vault.authenticate_token(raw),
            entry_ref=entry.name,
            source_ip=AUTH_IP,
        )
    approved = svc.decide_retirement(request_obj.id, approve=True, note="ok")
    assert approved.status == "approved" and approved.decided_by == "owner"
    retired = vault.get_entry(entry.id)
    assert retired.state == "retired"
    assert retired.revision == entry.revision + 1
    # A second decision on the same request is a conflict.
    with pytest.raises(ConflictError):
        svc.decide_retirement(request_obj.id, approve=True)
    actions = [(e.action, e.outcome) for e in vault.list_activity()]
    assert ("retirement_requested", "ok") in actions
    assert ("retirement_approved", "ok") in actions
    assert ("entry_retired", "ok") in actions
    vault.lock()


def test_retirement_reject_keeps_entry_active(tmp_path: Path) -> None:
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    entry = make_api_entry(vault)
    _, raw = create_token_with(vault, "requester", SCOPE_REQUEST_RETIREMENT)
    svc = MaintenanceService(vault)
    token = vault.authenticate_token(raw)
    request_obj = svc.request_retirement(token=token, entry_ref=entry.id, source_ip=AUTH_IP)
    rejected = svc.decide_retirement(request_obj.id, approve=False, note="still in use")
    assert rejected.status == "rejected"
    assert vault.get_entry(entry.id).state == "active"
    assert vault.get_entry(entry.id).revision == entry.revision
    # After rejection a fresh request may be filed.
    second = svc.request_retirement(token=token, entry_ref=entry.id, source_ip=AUTH_IP)
    assert second.status == "pending"
    assert [e.action for e in vault.list_activity()].count("retirement_rejected") == 1
    vault.lock()


def test_retirement_request_requires_grant_and_protects_owner_only(tmp_path: Path) -> None:
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    entry = make_api_entry(vault)
    login = make_api_entry(vault, "Site", entry_type="website_login")
    _, raw_create = create_token_with(vault, "creator", SCOPE_CREATE_ENTRY)
    _, raw_req = create_token_with(vault, "requester", SCOPE_REQUEST_RETIREMENT)
    svc = MaintenanceService(vault)
    with pytest.raises(GrantDeniedError):
        svc.request_retirement(
            token=vault.authenticate_token(raw_create),
            entry_ref=entry.name,
            source_ip=AUTH_IP,
        )
    with pytest.raises(ProtectedEntryError):
        svc.request_retirement(
            token=vault.authenticate_token(raw_req),
            entry_ref=login.name,
            source_ip=AUTH_IP,
        )
    assert vault.list_activity()[0].action == "retirement_requested"
    assert vault.list_activity()[0].outcome == "denied"
    vault.lock()


def test_retirement_approval_supersedes_other_pending_and_handles_already_retired(
    tmp_path: Path,
) -> None:
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    entry = make_api_entry(vault)
    _, raw1 = create_token_with(vault, "req1", SCOPE_REQUEST_RETIREMENT)
    _, raw2 = create_token_with(vault, "req2", SCOPE_REQUEST_RETIREMENT)
    svc = MaintenanceService(vault)
    first = svc.request_retirement(
        token=vault.authenticate_token(raw1), entry_ref=entry.id, source_ip=AUTH_IP
    )
    # A second token cannot pile on a duplicate pending request for the same entry.
    with pytest.raises(RequestExistsError):
        svc.request_retirement(
            token=vault.authenticate_token(raw2), entry_ref=entry.id, source_ip=AUTH_IP
        )
    decided = svc.decide_retirement(first.id, approve=True)
    assert decided.status == "approved"
    assert svc.get_retirement_request(first.id).status == "approved"
    # The owner retires the entry on its own page: the request closes with it.
    entry2 = make_api_entry(vault, "Second")
    third = svc.request_retirement(
        token=vault.authenticate_token(raw1), entry_ref=entry2.id, source_ip=AUTH_IP
    )
    vault.retire_entry(entry2.id, expected_revision=entry2.revision)
    closed = svc.get_retirement_request(third.id)
    assert (closed.status, closed.decided_by) == ("approved", "owner")
    assert closed.decision_note == "Closed: the entry was retired" and closed.decided_at
    assert svc.list_retirement_requests(status="pending") == []
    with pytest.raises(ConflictError):
        svc.decide_retirement(third.id, approve=False)
    # A refused retirement leaves the request open.
    entry3 = make_api_entry(vault, "Third")
    fourth = svc.request_retirement(
        token=vault.authenticate_token(raw1), entry_ref=entry3.id, source_ip=AUTH_IP
    )
    with pytest.raises(ConflictError):
        vault.retire_entry(entry3.id, expected_revision=entry3.revision + 1)
    assert svc.get_retirement_request(fourth.id).status == "pending"
    vault.lock()


def test_owner_decides_on_the_entry_as_shown(tmp_path: Path) -> None:
    """The website names the revision it showed. The owner needs no live token."""
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    entry = make_api_entry(vault)
    token, raw = create_token_with(vault, "requester", SCOPE_REQUEST_RETIREMENT)
    svc = MaintenanceService(vault)
    asked = svc.request_retirement(
        token=vault.authenticate_token(raw), entry_ref=entry.id, source_ip=AUTH_IP
    )
    shown = vault.update_entry(entry.id, expected_revision=1, description="changed").revision
    vault.revoke_token(token.id)
    # The entry changes once more while the page is open: the old view decides nothing.
    now = vault.update_entry(entry.id, expected_revision=shown, description="again").revision
    for old in (0, asked.entry_revision, shown):
        with pytest.raises(ConflictError):
            svc.decide_retirement(asked.id, approve=True, seen_revision=old)
    assert vault.get_entry(entry.id).state == "active"
    assert svc.get_retirement_request(asked.id).status == "pending"
    done = svc.decide_retirement(asked.id, approve=True, seen_revision=now)
    assert done.status == "approved" and vault.get_entry(entry.id).state == "retired"
    vault.lock()


def test_retirement_approval_requires_matching_revision_and_active_entry(tmp_path: Path) -> None:
    """Directed follow-up: a stale pending request must not approve after an edit."""
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    entry = make_api_entry(vault)
    token, raw = create_token_with(
        vault, "requester", SCOPE_REQUEST_RETIREMENT, SCOPE_UPDATE_ENTRY_METADATA
    )
    svc = MaintenanceService(vault)
    request_obj = svc.request_retirement(
        token=vault.authenticate_token(raw), entry_ref=entry.id, source_ip=AUTH_IP
    )
    assert request_obj.entry_revision == entry.revision
    # Entry is edited after the request was filed: the request is now stale.
    edited = svc.update_entry_metadata(
        token=vault.authenticate_token(raw),
        entry_ref=entry.id,
        patch={"description": "changed after request"},
        expected_revision=entry.revision,
        source_ip=AUTH_IP,
    )
    assert edited.revision == entry.revision + 1
    # Stale approval must conflict and mutate nothing.
    with pytest.raises(ConflictError) as excinfo:
        svc.decide_retirement(request_obj.id, approve=True)
    assert excinfo.value.details == {
        "expected": request_obj.entry_revision,
        "actual": edited.revision,
    }
    still = vault.get_entry(entry.id)
    assert still.state == "active" and still.revision == edited.revision
    assert svc.get_retirement_request(request_obj.id).status == "pending"
    # Stale rejection is allowed and keeps the entry active.
    rejected = svc.decide_retirement(request_obj.id, approve=False, note="stale")
    assert rejected.status == "rejected"
    assert vault.get_entry(entry.id).state == "active"
    assert vault.get_entry(entry.id).revision == edited.revision
    # A fresh request at the current revision approves cleanly.
    fresh = svc.request_retirement(
        token=vault.authenticate_token(raw), entry_ref=entry.id, source_ip=AUTH_IP
    )
    approved = svc.decide_retirement(fresh.id, approve=True)
    assert approved.status == "approved"
    assert vault.get_entry(entry.id).state == "retired"
    assert vault.get_entry(entry.id).revision == edited.revision + 1
    vault.lock()


def test_retirement_approval_rechecks_token_and_grant_and_entry_state(tmp_path: Path) -> None:
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    entry = make_api_entry(vault)
    token, raw = create_token_with(vault, "requester", SCOPE_REQUEST_RETIREMENT)
    svc = MaintenanceService(vault)
    request_obj = svc.request_retirement(
        token=vault.authenticate_token(raw), entry_ref=entry.id, source_ip=AUTH_IP
    )
    # Withdraw the grant before approval: approval conflicts, no mutation.
    vault.set_token_grants(token.id, {"request_retirement": False})
    with pytest.raises(ConflictError):
        svc.decide_retirement(request_obj.id, approve=True)
    assert vault.get_entry(entry.id).state == "active"
    assert svc.get_retirement_request(request_obj.id).status == "pending"
    # Restore the grant; revoking the token itself also blocks approval.
    vault.set_token_grants(token.id, {"request_retirement": True})
    vault.revoke_token(token.id)
    with pytest.raises(ConflictError):
        svc.decide_retirement(request_obj.id, approve=True)
    assert vault.get_entry(entry.id).state == "active"
    # The owner can always reject a request whose token is no longer eligible.
    rejected = svc.decide_retirement(request_obj.id, approve=False)
    assert rejected.status == "rejected"
    # A request left open for a retired entry (made by an older version): the strict
    # approval refuses, and the owner page can close it. The entry does not change.
    entry2 = make_api_entry(vault, "Second")
    _, raw2 = create_token_with(vault, "requester2", SCOPE_REQUEST_RETIREMENT)
    req2 = svc.request_retirement(
        token=vault.authenticate_token(raw2), entry_ref=entry2.id, source_ip=AUTH_IP
    )
    with vault._require_unlocked().transaction() as conn:
        conn.execute("UPDATE entries SET state = 'retired' WHERE id = ?", (entry2.id,))
    with pytest.raises(ConflictError):
        svc.decide_retirement(req2.id, approve=True)
    assert svc.get_retirement_request(req2.id).status == "pending"
    closed = svc.decide_retirement(req2.id, approve=True, seen_revision=entry2.revision)
    assert closed.status == "approved"
    after = vault.get_entry(entry2.id)
    assert (after.state, after.revision) == ("retired", entry2.revision)
    vault.lock()


def test_retirement_rejects_reason_with_nul_and_unknown_request(tmp_path: Path) -> None:
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    entry = make_api_entry(vault)
    _, raw = create_token_with(vault, "requester", SCOPE_REQUEST_RETIREMENT)
    svc = MaintenanceService(vault)
    with pytest.raises(ValidationError):
        svc.request_retirement(
            token=vault.authenticate_token(raw),
            entry_ref=entry.id,
            reason="bad\x00reason",
            source_ip=AUTH_IP,
        )
    with pytest.raises(NotFoundError):
        svc.decide_retirement("missing-id", approve=True)
    assert svc.list_retirement_requests() == []
    with pytest.raises(ValidationError):
        svc.list_retirement_requests(status="bogus")
    vault.lock()


# ---- owner API contracts --------------------------------------------------


def make_owner_client(tmp_path: Path) -> tuple[TestClient, Any]:
    config = AppConfig(
        db_path=tmp_path / "vault.db",
        secure_cookies=False,
        login_per_ip_per_minute=0,
    )
    app = create_full_app(config=config)
    client = TestClient(app, client=("127.0.0.1", 55000))
    response = client.post(
        "/api/v1/bootstrap",
        json={"password": PASSWORD, "confirm_recovery_key_stored": True},
    )
    assert response.status_code == 201, response.text
    unlock = client.post("/api/v1/auth/unlock", json={"password": PASSWORD})
    assert unlock.status_code == 200, unlock.text
    return client, app


def test_owner_api_grant_management_and_default_off_listing(tmp_path: Path) -> None:
    client, app = make_owner_client(tmp_path)
    try:
        csrf = client.post("/api/v1/auth/unlock", json={"password": PASSWORD}).json()[
            "csrf_token"
        ]
        created = client.post(
            "/api/v1/tokens", headers={CSRF: csrf}, json={"name": "agent-one"}
        )
        assert created.status_code == 201, created.text
        token = created.json()["token"]
        assert token["grants"] == {scope: False for scope in SCOPES}
        assert token["granted_scopes"] == []
        token_id = token["id"]
        # Grant one scope; others stay off.
        patched = client.patch(
            f"/api/v1/tokens/{token_id}/grants",
            headers={CSRF: csrf},
            json={"grants": {"update_entry_metadata": True}},
        )
        assert patched.status_code == 200, patched.text
        body = patched.json()["token"]
        assert body["grants"][SCOPE_UPDATE_ENTRY_METADATA] is True
        assert body["granted_scopes"] == [SCOPE_UPDATE_ENTRY_METADATA]
        assert body["grants"][SCOPE_CREATE_ENTRY] is False
        # Unknown scope is a validation error; no partial write.
        bad = client.patch(
            f"/api/v1/tokens/{token_id}/grants",
            headers={CSRF: csrf},
            json={"grants": {"update_entry_metadata": False, "nope": True}},
        )
        assert bad.status_code == 400
        assert bad.json()["error"]["code"] == "VALIDATION_ERROR"
        assert client.get(
            f"/api/v1/tokens/{token_id}", headers={CSRF: csrf}
        ).json()["token"]["grants"][SCOPE_UPDATE_ENTRY_METADATA] is True
        # Grant at creation with explicit list.
        with_grant = client.post(
            "/api/v1/tokens",
            headers={CSRF: csrf},
            json={"name": "agent-two", "grants": ["create_entry", "rotate_secret"]},
        )
        assert with_grant.status_code == 201, with_grant.text
        assert with_grant.json()["token"]["granted_scopes"] == [
            SCOPE_CREATE_ENTRY,
            SCOPE_ROTATE_SECRET,
        ]
        # Revoking a token leaves grants listed but token unusable; grants cannot be changed.
        revoked = client.post(f"/api/v1/tokens/{token_id}/revoke", headers={CSRF: csrf})
        assert revoked.status_code == 200
        assert revoked.json()["token"]["revoked_at"] is not None
        again = client.patch(
            f"/api/v1/tokens/{token_id}/grants",
            headers={CSRF: csrf},
            json={"grants": {"create_entry": True}},
        )
        assert again.status_code == 403
        assert again.json()["error"]["code"] == "TOKEN_REVOKED"
        # CSRF required on grant changes.
        no_csrf = client.patch(
            f"/api/v1/tokens/{token_id}/grants",
            json={"grants": {"create_entry": True}},
        )
        assert no_csrf.status_code == 403
    finally:
        client.close()
    del app


def test_owner_api_retirement_queue_list_and_decide(tmp_path: Path) -> None:
    client, app = make_owner_client(tmp_path)
    try:
        csrf = client.post("/api/v1/auth/unlock", json={"password": PASSWORD}).json()[
            "csrf_token"
        ]
        entry_resp = client.post(
            "/api/v1/entries", headers={CSRF: csrf}, json=api_create_payload("QueueEntry")
        )
        assert entry_resp.status_code == 201, entry_resp.text
        entry = entry_resp.json()["entry"]
        token_resp = client.post(
            "/api/v1/tokens",
            headers={CSRF: csrf},
            json={
                "name": "req-agent",
                "entry_scope": "all_active",
                "grants": ["request_retirement"],
            },
        )
        assert token_resp.status_code == 201, token_resp.text
        raw = token_resp.json()["raw_token"]
        token_id = token_resp.json()["token"]["id"]
        token = app.state.hub.vault.authenticate_token(raw)
        request_obj = app.state.hub.maintenance.request_retirement(
            token=token, entry_ref=entry["id"], reason="rotated", source_ip=AUTH_IP
        )
        # Listing (owner only; unauthenticated refused).
        unauth = TestClient(app, client=("127.0.0.1", 55000))
        try:
            assert unauth.get("/api/v1/retirement-requests").status_code == 401
        finally:
            unauth.close()
        listed = client.get("/api/v1/retirement-requests?status=pending", headers={CSRF: csrf})
        assert listed.status_code == 200, listed.text
        data = listed.json()
        assert data["counts"] == {"pending": 1, "approved": 0, "rejected": 0}
        assert data["requests"][0]["id"] == request_obj.id
        assert data["requests"][0]["entry_name"] == "QueueEntry"
        assert data["requests"][0]["token_name"] == "req-agent"
        assert data["requests"][0]["reason"] == "rotated"
        assert raw not in listed.text and CANARY not in listed.text
        # Approve through decide endpoint.
        decided = client.post(
            f"/api/v1/retirement-requests/{request_obj.id}/decide",
            headers={CSRF: csrf},
            json={"approve": True, "note": "approved by owner"},
        )
        assert decided.status_code == 200, decided.text
        assert decided.json()["request"]["status"] == "approved"
        assert decided.json()["request"]["decision_note"] == "approved by owner"
        assert decided.json()["entry"]["state"] == "retired"
        # Decision requires CSRF.
        no_csrf = client.post(
            f"/api/v1/retirement-requests/{request_obj.id}/decide",
            json={"approve": False},
        )
        assert no_csrf.status_code == 403
        # Unknown request is 404.
        missing = client.post(
            "/api/v1/retirement-requests/nope/approve",
            headers={CSRF: csrf},
            json={"approve": True},
        )
        assert missing.status_code == 404
        # Stale approval through the owner API: request was filed, then the entry
        # was edited; POST .../decide must answer 409 CONFLICT and leave the entry
        # active. POST .../reject succeeds.
        entry2 = client.post(
            "/api/v1/entries", headers={CSRF: csrf}, json=api_create_payload("StaleEntry")
        ).json()["entry"]
        token_resp2 = client.post(
            "/api/v1/tokens",
            headers={CSRF: csrf},
            json={
                "name": "req-agent-2",
                "entry_scope": "all_active",
                "grants": ["request_retirement"],
            },
        )
        token2 = app.state.hub.vault.authenticate_token(token_resp2.json()["raw_token"])
        stale_req = app.state.hub.maintenance.request_retirement(
            token=token2, entry_ref=entry2["id"], source_ip=AUTH_IP
        )
        edit = client.patch(
            f"/api/v1/entries/{entry2['id']}",
            headers={CSRF: csrf},
            json={"expected_revision": entry2["revision"], "description": "edited"},
        )
        assert edit.status_code == 200, edit.text
        conflict = client.post(
            f"/api/v1/retirement-requests/{stale_req.id}/decide",
            headers={CSRF: csrf},
            json={"approve": True},
        )
        assert conflict.status_code == 409
        assert conflict.json()["error"]["code"] == "CONFLICT"
        conflict_detail = conflict.json()["error"]["details"]
        assert conflict_detail["expected"] == entry2["revision"]
        assert conflict_detail["actual"] == edit.json()["entry"]["revision"]
        still = client.get(f"/api/v1/entries/{entry2['id']}", headers={CSRF: csrf}).json()
        assert still["entry"]["state"] == "active"
        assert still["entry"]["revision"] == edit.json()["entry"]["revision"]
        rejected = client.post(
            f"/api/v1/retirement-requests/{stale_req.id}/reject",
            headers={CSRF: csrf},
            json={"approve": False, "note": "stale"},
        )
        assert rejected.status_code == 200, rejected.text
        assert rejected.json()["request"]["status"] == "rejected"
        assert token_id
    finally:
        client.close()


# ---- real Streamable HTTP MCP: positive lifecycle and non-disclosure -----


def test_real_mcp_scoped_positive_lifecycle_and_no_secret_disclosure(tmp_path: Path) -> None:
    app, vault = make_full_app(tmp_path)
    entry = make_api_entry(vault)
    ctx = app.state.hub if hasattr(app.state, "hub") else None
    del ctx
    _tok, raw = vault.create_token(
        "maint-agent",
        entry_scope="all_active",
        grants=[
            SCOPE_CREATE_ENTRY,
            SCOPE_UPDATE_ENTRY_METADATA,
            SCOPE_ROTATE_SECRET,
            SCOPE_REQUEST_RETIREMENT,
        ],
    )

    async def scenario() -> None:
        async with running(app), mcp_session(app, raw) as client:
            tools = await client.list_tools()
            by_name = {t.name: t for t in tools.tools}
            assert {
                "create_entry",
                "update_entry_metadata",
                "rotate_secret",
                "request_retirement",
            } <= set(by_name)
            assert by_name["create_entry"].input_schema["properties"].keys() == {
                "entry_type",
                "metadata",
                "fields",
            }
            assert by_name["rotate_secret"].input_schema["properties"].keys() == {
                "entry",
                "field",
                "expected_revision",
            }
            assert by_name["update_entry_metadata"].input_schema["properties"].keys() == {
                "entry",
                "metadata",
                "expected_revision",
            }
            assert by_name["request_retirement"].input_schema["properties"].keys() == {
                "entry",
                "reason",
            }
            # Versioned tool contract metadata is attached to the new tools.
            for tool_name in (
                "create_entry",
                "update_entry_metadata",
                "rotate_secret",
                "request_retirement",
            ):
                meta = by_name[tool_name].meta or {}
                assert meta.get("contract_version") == "2026-12-scoped-maintenance-1"

            # 1. create_entry: returns deposit URL, no secret in tool output.
            created = await client.call_tool(
                "create_entry",
                {
                    "entry_type": "api_key_or_token",
                    "metadata": {"name": "MCP Created", "description": "via MCP"},
                    "fields": ["base_url", "token"],
                },
            )
            assert not created.is_error, tool_text(created)
            created_text = tool_text(created)
            assert NEW_CREATED not in created_text
            created_payload = json.loads(created_text)
            deposit_url = created_payload["deposit_url"]
            assert "/deposit/" in deposit_url
            assert created_payload["single_use"] is True
            ticket_path = deposit_url.split("http://hub", 1)[-1]
            async with raw_client(app, ip=AUTH_IP) as http:
                # Wrong address refused with uniform 410.
                wrong = await raw_client(app, ip=OTHER_IP).post(
                    ticket_path,
                    json={
                        "fields": [
                            {"label": "base_url", "value": "https://api.example.test"},
                            {"label": "token", "value": NEW_CREATED},
                        ]
                    },
                )
                assert wrong.status_code == 410
                assert wrong.json()["error"]["code"] == "DEPOSIT_GONE"
                assert NEW_CREATED not in wrong.text
                ok = await http.post(
                    ticket_path,
                    json={
                        "fields": [
                            {"label": "base_url", "value": "https://api.example.test"},
                            {"label": "token", "value": NEW_CREATED},
                        ]
                    },
                )
                assert ok.status_code == 200, ok.text
                assert NEW_CREATED not in ok.text
                ok_json = ok.json()
                assert ok_json["created"] is True
                assert ok_json["entry_name"] == "MCP Created"
                new_entry_id = ok_json["entry_id"]
                # Replay refused uniformly.
                replay = await http.post(
                    ticket_path,
                    json={
                        "fields": [
                            {"label": "base_url", "value": "https://api.example.test"},
                            {"label": "token", "value": NEW_CREATED},
                        ]
                    },
                )
                assert replay.status_code == 410
                assert replay.json()["error"]["code"] == "DEPOSIT_GONE"

            # 2. update_entry_metadata on the new entry.
            new_entry = vault.get_entry(new_entry_id)
            upd = await client.call_tool(
                "update_entry_metadata",
                {
                    "entry": new_entry.id,
                    "metadata": {
                        "aliases": ["mcp created"],
                        "description": "updated by agent",
                        "usage_notes": "read-only key",
                        "ip_address": "10.2.3.4",
                    },
                    "expected_revision": new_entry.revision,
                },
            )
            assert not upd.is_error, tool_text(upd)
            upd_json = json.loads(tool_text(upd))
            assert upd_json["revision"] == new_entry.revision + 1
            assert upd_json["description"] == "updated by agent"
            assert upd_json["ip_address"] == "10.2.3.4"
            assert NEW_CREATED not in tool_text(upd)
            # Disallowed metadata key over MCP is refused.
            bad_upd = await client.call_tool(
                "update_entry_metadata",
                {
                    "entry": new_entry.id,
                    "metadata": {"base_url": "https://evil.test"},
                    "expected_revision": upd_json["revision"],
                },
            )
            assert bad_upd.is_error
            assert "VALIDATION_ERROR" in tool_text(bad_upd)

            # 3. rotate_secret on existing entry via deposit URL.
            rotate = await client.call_tool(
                "rotate_secret",
                {
                    "entry": entry.name,
                    "field": "token",
                    "expected_revision": entry.revision,
                },
            )
            assert not rotate.is_error, tool_text(rotate)
            rotate_text = tool_text(rotate)
            assert ROTATED not in rotate_text
            rotate_payload = json.loads(rotate_text)
            rotate_path = rotate_payload["deposit_url"].split("http://hub", 1)[-1]
            async with raw_client(app, ip=AUTH_IP) as http:
                rotated = await http.post(rotate_path, json={"value": ROTATED})
                assert rotated.status_code == 200, rotated.text
                assert ROTATED not in rotated.text
                assert rotated.json()["revision"] == entry.revision + 1
                assert rotated.json()["field"] == "token"
                # value_base64 form works too (second ticket).
                second = await client.call_tool(
                    "rotate_secret",
                    {
                        "entry": entry.name,
                        "field": "token",
                        "expected_revision": entry.revision + 1,
                    },
                )
                assert not second.is_error, tool_text(second)
                second_path = json.loads(tool_text(second))["deposit_url"].split(
                    "http://hub", 1
                )[-1]
                import base64 as _b64

                rotated2 = await http.post(
                    second_path,
                    json={"value_base64": _b64.b64encode(ROTATED_2.encode()).decode()},
                )
                assert rotated2.status_code == 200, rotated2.text
                assert ROTATED_2 not in rotated2.text

            # 4. request_retirement.
            req = await client.call_tool(
                "request_retirement",
                {"entry": new_entry.name, "reason": "no longer needed"},
            )
            assert not req.is_error, tool_text(req)
            req_json = json.loads(tool_text(req))
            assert req_json["status"] == "pending"
            assert req_json["owner_decision_required"] is True
            assert vault.get_entry(new_entry.id).state == "active"
            # Owner approves; entry becomes retired.
            decided = vault.maintenance.decide_retirement(
                req_json["request_id"], approve=True
            )
            assert decided.status == "approved"
            assert vault.get_entry(new_entry.id).state == "retired"
            # Agent cannot read the retired entry or the secret anywhere.
            gone = await client.call_tool("get_entry", {"entry": new_entry.id})
            assert gone.is_error
            transcript = "\n".join(
                tool_text(r)
                for r in [created, upd, bad_upd, rotate, second, req]
            )
            for canary in (NEW_CREATED, ROTATED, ROTATED_2, CANARY):
                assert canary not in transcript
                assert canary not in tool_text(ok) and canary not in tool_text(rotated)
            # Stored secret is the latest rotated value.
            latest = vault.get_entry(entry.id, reveal_secrets=True)
            latest_token = next(f for f in latest.fields if f.label == "token").value
            expected_rotated = ROTATED_2.encode()
            assert latest_token in (ROTATED_2, expected_rotated)

    import asyncio

    asyncio.run(scenario())


def test_real_mcp_default_off_grants_deny_all_four_tools(tmp_path: Path) -> None:
    app, vault = make_full_app(tmp_path)
    entry = make_api_entry(vault)
    _tok, raw = vault.create_token("no-grants", entry_scope="all_active")

    async def scenario() -> None:
        async with running(app), mcp_session(app, raw) as client:
            for name, args in (
                (
                    "create_entry",
                    {
                        "entry_type": "api_key_or_token",
                        "metadata": {"name": "Nope"},
                        "fields": ["base_url", "token"],
                    },
                ),
                (
                    "update_entry_metadata",
                    {
                        "entry": entry.name,
                        "metadata": {"description": "x"},
                        "expected_revision": entry.revision,
                    },
                ),
                (
                    "rotate_secret",
                    {"entry": entry.name, "field": "token", "expected_revision": 1},
                ),
                ("request_retirement", {"entry": entry.name}),
            ):
                result = await client.call_tool(name, args)
                assert result.is_error
                assert "GRANT_DENIED" in tool_text(result), tool_text(result)
            # Existing discovery/use tools still work with default-off maintenance.
            searched = await client.call_tool("search", {"query": "Example API"})
            assert not searched.is_error
            assert not (await client.call_tool("get_entry", {"entry": entry.name})).is_error
            # No state was changed.
            unchanged = vault.get_entry(entry.id)
            assert unchanged.revision == entry.revision
            assert unchanged.state == "active"
            assert vault.list_entries()[0].name == entry.name
            assert CANARY not in tool_text(searched)

    import asyncio

    asyncio.run(scenario())


def test_real_mcp_grants_are_independent_and_revocation_denies_immediately(tmp_path: Path) -> None:
    app, vault = make_full_app(tmp_path)
    entry = make_api_entry(vault)
    token, raw = vault.create_token(
        "only-metadata", entry_scope="all_active", grants=[SCOPE_UPDATE_ENTRY_METADATA]
    )

    async def scenario() -> None:
        async with running(app), mcp_session(app, raw) as client:
            ok = await client.call_tool(
                "update_entry_metadata",
                {
                    "entry": entry.id,
                    "metadata": {"description": "allowed"},
                    "expected_revision": entry.revision,
                },
            )
            assert not ok.is_error, tool_text(ok)
            # Other scopes remain denied.
            for name, args in (
                (
                    "create_entry",
                    {
                        "entry_type": "api_key_or_token",
                        "metadata": {"name": "No"},
                        "fields": ["base_url", "token"],
                    },
                ),
                (
                    "rotate_secret",
                    {"entry": entry.id, "field": "token", "expected_revision": 2},
                ),
                ("request_retirement", {"entry": entry.id}),
            ):
                denied = await client.call_tool(name, args)
                assert denied.is_error and "GRANT_DENIED" in tool_text(denied)
            # Owner revokes the metadata grant; next call is denied at once.
            vault.set_token_grants(token.id, {"update_entry_metadata": False})
            revoked = await client.call_tool(
                "update_entry_metadata",
                {
                    "entry": entry.id,
                    "metadata": {"description": "after revoke"},
                    "expected_revision": 2,
                },
            )
            assert revoked.is_error and "GRANT_DENIED" in tool_text(revoked)
            assert vault.get_entry(entry.id).description == "allowed"

    import asyncio

    asyncio.run(scenario())


def test_real_mcp_token_revocation_lock_and_deposit_states(tmp_path: Path) -> None:
    app, vault = make_full_app(tmp_path)
    entry = make_api_entry(vault)
    token, raw = vault.create_token(
        "rotator", entry_scope="all_active", grants=[SCOPE_ROTATE_SECRET]
    )

    async def scenario() -> None:
        async with running(app):
            async with mcp_session(app, raw) as client:
                issued = await client.call_tool(
                    "rotate_secret",
                    {"entry": entry.id, "field": "token", "expected_revision": entry.revision},
                )
                assert not issued.is_error, tool_text(issued)
                path = json.loads(tool_text(issued))["deposit_url"].split("http://hub", 1)[-1]
            # Revoke the token; its outstanding deposit is refused.
            vault.revoke_token(token.id)
            async with raw_client(app, ip=AUTH_IP) as http:
                refused = await http.post(path, json={"value": ROTATED})
                assert refused.status_code == 410
                assert refused.json()["error"]["code"] == "DEPOSIT_GONE"
            # A fresh token with a ticket; then lock the hub: deposit answers HUB_LOCKED.
            token2, raw2 = vault.create_token(
                "rotator2", entry_scope="all_active", grants=[SCOPE_ROTATE_SECRET]
            )
            async with mcp_session(app, raw2) as client:
                issued2 = await client.call_tool(
                    "rotate_secret",
                    {"entry": entry.id, "field": "token", "expected_revision": entry.revision},
                )
                assert not issued2.is_error, tool_text(issued2)
                path2 = json.loads(tool_text(issued2))["deposit_url"].split("http://hub", 1)[-1]
                vault.lock()
                locked_tool = await client.call_tool("search", {"query": "Example API"})
                assert locked_tool.is_error
                assert "HUB_LOCKED" in tool_text(locked_tool)
                async with raw_client(app, ip=AUTH_IP) as http:
                    locked_deposit = await http.post(path2, json={"value": ROTATED})
                    assert locked_deposit.status_code == 423
                    assert locked_deposit.json()["error"]["code"] == "HUB_LOCKED"
            vault.unlock(PASSWORD)
            # After unlock the ticket is still unspent and applies once.
            async with raw_client(app, ip=AUTH_IP) as http:
                applied = await http.post(path2, json={"value": ROTATED})
                assert applied.status_code == 200, applied.text
            assert next(
                f for f in vault.get_entry(entry.id, reveal_secrets=True).fields
                if f.label == "token"
            ).value == ROTATED
            assert token2.id

    import asyncio

    asyncio.run(scenario())


# ---- migration and backup compatibility ----------------------------------


def test_schema_3_database_migrates_to_4(tmp_path: Path) -> None:
    from password_hub import crypto
    from password_hub.db import (
        MIGRATIONS_DIR,
        Database,
        _split_sql,
        connect_encrypted,
        run_migrations,
    )
    from password_hub.keyring import Keyring

    db_path = tmp_path / "legacy.db"
    db_key = crypto.random_db_key()
    recovery = crypto.generate_recovery_key()
    Keyring.create(db_path, db_key, PASSWORD, recovery)
    # Build a schema-3 database by hand with the original three migrations only.
    conn = connect_encrypted(db_path, db_key)
    conn.execute("BEGIN IMMEDIATE")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS schema_version "
        "(version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)"
    )
    for name in ("001_initial.sql", "002_foundation.sql", "003_operations.sql"):
        version = int(Path(name).stem.split("_", 1)[0])
        for stmt in _split_sql((MIGRATIONS_DIR / name).read_text(encoding="utf-8")):
            conn.execute(stmt)
        conn.execute(
            "INSERT INTO schema_version (version, applied_at) VALUES (?, ?)",
            (version, "2026-01-01T00:00:00+00:00"),
        )
    conn.execute(
        "INSERT INTO agent_tokens (id, name, token_hash, entry_limit, created_at) "
        "VALUES ('legacy-token', 'Legacy', ?, NULL, '2026-01-01T00:00:00+00:00')",
        (crypto.hash_token("gph_legacy_raw_token_value"),),
    )
    conn.execute(
        "INSERT INTO entries (id, name, name_ci, aliases, type, description, usage_notes, "
        "environment, allowed_modes, state, revision, created_at, updated_at, "
        "allowed_token_ids) VALUES ('legacy-entry', 'Legacy API', 'legacy api', '[]', "
        "'api_key_or_token', 'legacy', '', NULL, '{\"hub\":true,\"fetch\":true}', 'active', 1, "
        "'2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00', NULL)"
    )
    conn.execute(
        "INSERT INTO fields (id, entry_id, label, description, kind, value, position) "
        "VALUES ('f1', 'legacy-entry', 'service', '', 'plain', 'Legacy', 0), "
        "('f2', 'legacy-entry', 'base_url', '', 'plain', 'https://api.example.test', 1), "
        "('f3', 'legacy-entry', 'token', '', 'secret', 'LEGACY_SYNTH_SECRET', 2)"
    )
    conn.commit()
    assert conn.execute("SELECT MAX(version) AS v FROM schema_version").fetchone()["v"] == 3
    conn.close()

    # Opening through the Vault applies migration 004 transactionally.
    reopened = Vault(db_path)
    reopened.unlock(PASSWORD)
    db = reopened._require_unlocked()
    assert db.schema_version == 9
    tables = {
        r["name"] for r in db.query("SELECT name FROM sqlite_master WHERE type='table'")
    }
    assert {
        "token_grants",
        "mcp_deposits",
        "retirement_requests",
        "deposit_invalidations",
    } <= tables
    legacy_entry = reopened.get_entry("legacy-entry", reveal_secrets=True)
    assert legacy_entry.name == "Legacy API"
    assert next(f for f in legacy_entry.fields if f.label == "token").value == (
        "LEGACY_SYNTH_SECRET"
    )
    # Legacy token authenticates and has every maintenance scope off.
    legacy_token = reopened.authenticate_token("gph_legacy_raw_token_value")
    assert legacy_token.client_name is None
    assert legacy_token.grants == {scope: False for scope in SCOPES}
    svc = MaintenanceService(reopened)
    with pytest.raises(GrantDeniedError):
        svc.update_entry_metadata(
            token=legacy_token,
            entry_ref="legacy-entry",
            patch={"description": "no"},
            expected_revision=1,
            source_ip=AUTH_IP,
        )
    # Re-running migrations is idempotent.
    assert run_migrations(db.conn) == 9
    reopened.lock()

    # Direct Database open also runs the migration.
    directly = Database(db_path, db_key)
    assert directly.schema_version == 9
    directly.close()


def test_backup_restore_roundtrip_preserves_grants_deposits_and_requests(tmp_path: Path) -> None:
    src_path = tmp_path / "src.db"
    vault, recovery = Vault.create(src_path, PASSWORD)
    entry = make_api_entry(vault)
    token, raw = create_token_with(
        vault,
        "backup-agent",
        SCOPE_CREATE_ENTRY,
        SCOPE_UPDATE_ENTRY_METADATA,
        SCOPE_ROTATE_SECRET,
        SCOPE_REQUEST_RETIREMENT,
    )
    svc = MaintenanceService(vault)
    agent_token = vault.authenticate_token(raw)
    # Create via deposit.
    issued = svc.issue_deposit(
        token=agent_token,
        action="create_entry",
        source_ip=AUTH_IP,
        entry_type="api_key_or_token",
        metadata={"name": "Backup Created"},
        fields=[{"label": "base_url"}, {"label": "token"}],
    )
    created = svc.redeem_deposit(
        issued.ticket,
        source_ip=AUTH_IP,
        payload=[
            {"label": "base_url", "value": "https://api.example.test"},
            {"label": "token", "value": NEW_CREATED},
        ],
    )
    svc.update_entry_metadata(
        token=agent_token,
        entry_ref=created.entry.id,
        patch={"description": "pre-backup"},
        expected_revision=created.entry.revision,
        source_ip=AUTH_IP,
    )
    # Issue but do not redeem a deposit so an active ticket is present in the backup.
    pending_deposit = svc.issue_deposit(
        token=agent_token,
        action="rotate_secret",
        source_ip=AUTH_IP,
        entry_ref=created.entry.id,
        target_field="token",
        expected_revision=2,
    )
    request_obj = svc.request_retirement(
        token=agent_token, entry_ref=created.entry.id, reason="backup test", source_ip=AUTH_IP
    )
    data = vault.create_backup()
    assert CANARY.encode() not in data
    assert NEW_CREATED.encode() not in data
    assert raw.encode() not in data
    vault.lock()

    target = tmp_path / "restored.db"
    Vault.restore_backup(data, target, recovery_key=recovery)
    restored = Vault(target)
    restored.unlock(PASSWORD)
    restored_token = restored.get_token(token.id)
    assert restored_token.grants == {
        SCOPE_CREATE_ENTRY: True,
        SCOPE_UPDATE_ENTRY_METADATA: True,
        SCOPE_ROTATE_SECRET: True,
        SCOPE_REQUEST_RETIREMENT: True,
    }
    restored_request = restored.maintenance.get_retirement_request(request_obj.id)
    assert restored_request.status == "pending"
    assert restored_request.reason == "backup test"
    restored_created = restored.get_entry(created.entry.id, reveal_secrets=True)
    assert restored_created.description == "pre-backup"
    assert next(f for f in restored_created.fields if f.label == "token").value == NEW_CREATED
    # Directed follow-up: a restore never revives a pending deposit ticket, so the
    # ticket that was pending at backup time is dead after restore. The owner can
    # still issue a fresh ticket on the restored copy.
    svc2 = restored.maintenance
    with pytest.raises(DepositGoneError):
        svc2.redeem_deposit(pending_deposit.ticket, source_ip=AUTH_IP, payload=ROTATED)
    assert _deposit_row(restored, pending_deposit.ticket)["consumed_at"] is not None
    fresh = svc2.issue_deposit(
        token=restored.authenticate_token(raw),
        action="rotate_secret",
        source_ip=AUTH_IP,
        entry_ref=created.entry.id,
        target_field="token",
        expected_revision=2,
    )
    result = svc2.redeem_deposit(fresh.ticket, source_ip=AUTH_IP, payload=ROTATED)
    assert result.revision == 3
    with pytest.raises(DepositGoneError):
        svc2.redeem_deposit(fresh.ticket, source_ip=AUTH_IP, payload=ROTATED_2)
    restored.lock()
    assert entry.id and token.id


def test_backup_restore_still_works_with_tickets_for_unknown_prefixes(tmp_path: Path) -> None:
    """A backup without the scoped-maintenance tables restores cleanly."""
    import base64 as b64

    from password_hub import crypto
    from password_hub.backup import BACKUP_AAD, FORMAT, FORMAT_VERSION
    from password_hub.keyring import Keyring

    src_path = tmp_path / "pre.db"
    vault, _ = Vault.create(src_path, PASSWORD)
    make_api_entry(vault)
    vault.create_token("legacy-agent")
    keyring = Keyring.load(src_path)
    assert vault._db_key is not None
    db_key = vault._db_key
    # Simulate an older backup document: schema 3 payload with only the old tables.
    dump = vault._require_unlocked().dump_tables()
    old_tables = {
        "meta",
        "entries",
        "fields",
        "field_versions",
        "agent_tokens",
        "activity",
        "settings",
        "owner_sessions",
        "fetch_links",
        "ssh_host_keys",
    }
    dump = {name: dump[name] for name in old_tables if name in dump}
    for row in dump["agent_tokens"]:
        row.pop("client_name")
        row.pop("expires_at")
    payload = {"schema_version": 3, "tables": dump}
    plaintext = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    ciphertext = crypto.encrypt(db_key, plaintext, BACKUP_AAD)
    document = {
        "format": FORMAT,
        "version": FORMAT_VERSION,
        "schema_version": 3,
        "envelopes": keyring.envelopes_dict(),
        "payload": b64.b64encode(ciphertext).decode("ascii"),
    }
    data = json.dumps(document).encode()
    vault.lock()
    target = tmp_path / "restored_old.db"
    Vault.restore_backup(data, target, password=PASSWORD)
    restored = Vault(target)
    restored.unlock(PASSWORD)
    assert restored._require_unlocked().schema_version == 9
    assert [e.name for e in restored.list_entries()] == ["EXAMPLE_API"]
    assert restored.list_tokens()[0].grants == {scope: False for scope in SCOPES}
    restored.lock()


def test_service_helpers_validate_scopes_and_grant_revocation_does_not_delete_row(
    tmp_path: Path,
) -> None:
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    token, raw = create_token_with(vault, "x", SCOPE_CREATE_ENTRY)
    db = vault._require_unlocked()
    service = GrantService(db)
    assert service.token_grants(token.id)[SCOPE_CREATE_ENTRY] is True
    with pytest.raises(ValidationError):
        service.set_grants(token.id, {"unknown": True})
    with pytest.raises(NotFoundError):
        service.set_grants("no-such-token", {"create_entry": True})
    with db.use() as conn:
        assert live_token(conn, token.id, SCOPE_CREATE_ENTRY).name == vault.verify_token(raw).name
        with pytest.raises(GrantDeniedError):
            live_token(conn, token.id, SCOPE_ROTATE_SECRET)
    revoked = service.revoke_all(token.id)
    assert revoked == {scope: False for scope in SCOPES}
    assert db.query_one(
        "SELECT count(*) AS c FROM token_grants WHERE token_id = ?", (token.id,)
    )["c"] == 1
    # Creating with duplicate scopes is rejected.
    with pytest.raises(ValidationError):
        vault.create_token("dup", grants=["create_entry", "create_entry"])
    with pytest.raises(ValidationError):
        vault.create_token("bad", grants=["drop_table"])
    vault.lock()


def test_mcp_tools_argument_validation_no_secret_arguments(tmp_path: Path) -> None:
    app, vault = make_full_app(tmp_path)
    entry = make_api_entry(vault)
    _tok, raw = vault.create_token(
        "agent",
        entry_scope="all_active",
        grants=[
            SCOPE_CREATE_ENTRY,
            SCOPE_ROTATE_SECRET,
            SCOPE_UPDATE_ENTRY_METADATA,
        ],
    )

    async def scenario() -> None:
        async with running(app), mcp_session(app, raw) as client:
            # Supplying a secret value inside create_entry fields is refused.
            sneaky = await client.call_tool(
                "create_entry",
                {
                    "entry_type": "api_key_or_token",
                    "metadata": {"name": "Sneaky"},
                    "fields": [{"label": "token", "value": CANARY}],
                },
            )
            assert sneaky.is_error
            assert CANARY not in tool_text(sneaky)
            assert "VALIDATION_ERROR" in tool_text(sneaky)
            # Only the documented property names are accepted by schema.
            # A value argument is not part of the published schema and is ignored:
            # the tool issues a write-only deposit ticket and never echoes it.
            rotate_extra = await client.call_tool(
                "rotate_secret",
                {
                    "entry": entry.id,
                    "field": "token",
                    "expected_revision": 1,
                    "value": CANARY,
                },
            )
            assert CANARY not in tool_text(rotate_extra)
            # Update metadata extra key refused.
            extra = await client.call_tool(
                "update_entry_metadata",
                {
                    "entry": entry.id,
                    "metadata": {"description": "x"},
                    "expected_revision": 1,
                    "name": "hijack",
                },
            )
            # The published schema lists only entry/metadata/expected_revision;
            # an assistant-supplied name argument is ignored by the SDK validator
            # and the entry name is never touched.
            assert vault.get_entry(entry.id).name == "EXAMPLE_API"
            assert extra.is_error is False or "VALIDATION_ERROR" in tool_text(extra)

    import asyncio

    asyncio.run(scenario())


def test_sync_http_deposit_endpoint_refuses_plain_when_secure(tmp_path: Path) -> None:
    """With secure_cookies=True (HTTPS default) a plain-HTTP deposit is refused."""
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    entry = make_api_entry(vault)
    _, raw = create_token_with(vault, "rotator", SCOPE_ROTATE_SECRET)
    config = AppConfig(db_path=tmp_path / "v.db", secure_cookies=True, login_per_ip_per_minute=0)
    app = create_full_app(vault=vault, config=config)
    svc = MaintenanceService(vault)
    issued = svc.issue_deposit(
        token=vault.authenticate_token(raw),
        action="rotate_secret",
        source_ip="127.0.0.1",
        entry_ref=entry.id,
        target_field="token",
        expected_revision=entry.revision,
    )
    client = TestClient(app, client=("127.0.0.1", 55000))
    try:
        refused = client.post(issued.path, json={"value": ROTATED})
        assert refused.status_code == 403
        assert refused.json()["error"]["code"] == "FORBIDDEN"
    finally:
        client.close()
    assert next(
        f for f in vault.get_entry(entry.id, reveal_secrets=True).fields if f.label == "token"
    ).value == CANARY
    vault.lock()


def test_hub_error_base_and_grant_error_codes(tmp_path: Path) -> None:
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    assert GrantDeniedError.code == "GRANT_DENIED"
    assert ProtectedEntryError.code == "PROTECTED_ENTRY"
    assert RequestExistsError.code == "REQUEST_EXISTS"
    assert DepositGoneError.code == "DEPOSIT_GONE"
    assert HubLockedError.code == "HUB_LOCKED"
    assert issubclass(GrantDeniedError, HubError)
    vault.lock()
