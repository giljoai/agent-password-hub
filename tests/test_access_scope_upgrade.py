"""Explicit token scope, legacy upgrade and revision-safety witnesses.

Synthetic fixtures only. These tests expect the ``entry_scope``/``all_active``
contract, legacy storage interpretation without migration, exact
``wrong revision: the current revision is N`` conflicts, scope-bound
maintenance, and fail-closed ticket/request handling.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, cast

import httpx2
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from legacy_scope_fixture import (
    CANARY,
    ENTRY_IDS,
    EXPECTED_GRANTS,
    FIXTURE_INVOCATION,
    LEGACY_SCHEMA_VERSION,
    PASSWORD,
    RECOVERY_KEY,
    TOKEN_IDS,
    LegacyScopeFixture,
    build_legacy_scope_vault,
    expected_applicable,
    expected_discover,
    expected_fetch,
    expected_hub,
    snapshot_scope_and_grant_rows,
)
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from password_hub import Vault
from password_hub.app import create_app, create_full_app
from password_hub.errors import NotFoundError, TokenError, ValidationError
from password_hub.grants import SCOPES
from password_hub.hub_state import AppConfig

AUTH_IP = "10.0.0.5"
CSRF = "X-CSRF-Token"
ROTATED = "SYNTH_ROTATED_SECRET_VALUE_001122334455"
BROAD_SCOPE = "all_active"
SELECTED_SCOPE = "selected_only"


# ---- shared helpers -------------------------------------------------------


def _api_fields(secret: str = CANARY) -> list[dict[str, Any]]:
    return [
        {"label": "service", "kind": "plain", "value": "Synthetic service"},
        {"label": "base_url", "kind": "plain", "value": "https://api.example.test"},
        {"label": "token", "kind": "secret", "value": secret, "description": "token"},
    ]


def make_entry(
    vault: Vault,
    name: str,
    *,
    secret: str = CANARY,
    allowed_token_ids: list[str] | None = None,
    allowed_modes: set[str] | None = None,
    entry_type: str = "api_key_or_token",
) -> Any:
    return vault.create_entry(
        name=name,
        entry_type=entry_type,
        fields=_api_fields(secret),
        aliases=[f"{name} alias"],
        description=f"{name} description",
        usage_notes=f"{name} usage notes",
        allowed_modes=allowed_modes,
        allowed_token_ids=allowed_token_ids,
    )


def make_full_app(tmp_path: Path) -> tuple[Any, Vault]:
    vault, _ = Vault.create(tmp_path / "vault.db", PASSWORD)
    config = AppConfig(db_path=tmp_path / "vault.db", secure_cookies=False)
    return create_full_app(vault=vault, config=config), vault


@asynccontextmanager
async def running(app: Any) -> AsyncIterator[None]:
    async with app.router.lifespan_context(app):
        yield


@asynccontextmanager
async def mcp_session(app: Any, raw_token: str, *, ip: str = AUTH_IP) -> AsyncIterator[Client]:
    transport = httpx2.ASGITransport(app=app, client=(ip, 5000))
    headers = {"Authorization": f"Bearer {raw_token}"}
    async with (
        httpx2.AsyncClient(transport=transport, base_url="http://hub", headers=headers) as http,
        Client(streamable_http_client("http://hub/mcp", http_client=http)) as client,
    ):
        yield client


def raw_client(app: Any, *, ip: str = AUTH_IP) -> httpx2.AsyncClient:
    transport = httpx2.ASGITransport(app=app, client=(ip, 5000))
    return httpx2.AsyncClient(transport=transport, base_url="http://hub")


def tool_text(result: Any) -> str:
    return "\n".join(item.text for item in result.content if hasattr(item, "text"))


def _owner_api_client(tmp_path: Path) -> TestClient:
    app = create_app(
        config=AppConfig(
            db_path=tmp_path / "vault.db",
            secure_cookies=False,
            login_per_ip_per_minute=0,
        )
    )
    client = TestClient(app, client=("127.0.0.1", 55000))
    boot = client.post(
        "/api/v1/bootstrap",
        json={"password": PASSWORD, "confirm_recovery_key_stored": True},
    )
    assert boot.status_code == 201, boot.text
    sign_in = client.post("/api/v1/auth/unlock", json={"password": PASSWORD})
    assert sign_in.status_code == 200, sign_in.text
    client.headers.update({CSRF: sign_in.json()["csrf_token"]})
    return client


def _website_client(app: Any) -> tuple[TestClient, str]:
    client = TestClient(app, client=("127.0.0.1", 55010))
    setup = client.post(
        "/setup",
        data={"password": PASSWORD, "confirm_recovery_key_stored": "1"},
        follow_redirects=False,
    )
    assert setup.status_code == 201, setup.text
    sign_in = client.post("/sign-in", data={"password": PASSWORD}, follow_redirects=False)
    assert sign_in.status_code == 303, sign_in.text
    csrf = client.cookies.get("gph_csrf")
    assert csrf
    return client, csrf


def _entry_edit_form(entry: Any, csrf: str, **overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "csrf_token": csrf,
        "expected_revision": str(entry.revision),
        "name": entry.name,
        "aliases": "\n".join(entry.aliases),
        "description": entry.description,
        "usage_notes": entry.usage_notes,
        "environment": entry.environment or "",
        "modes": sorted(entry.allowed_modes),
    }
    for field in entry.fields:
        key = f"field__edit__{field.label}"
        data[key] = str(field.value) if field.kind == "plain" else ""
    data.update(overrides)
    return data


@pytest.fixture()
def legacy_scope_vault(tmp_path: Path) -> LegacyScopeFixture:
    return build_legacy_scope_vault(tmp_path / "legacy" / "vault.db")


# ---- legacy fixture + upgrade --------------------------------------------


def test_legacy_fixture_is_reproducible_baseline_schema_and_rows(
    legacy_scope_vault: LegacyScopeFixture,
) -> None:
    fixture = legacy_scope_vault
    assert FIXTURE_INVOCATION["builder"].startswith("legacy_scope_fixture.")
    restore_inputs = FIXTURE_INVOCATION["restore_inputs"]
    assert restore_inputs["password"] == fixture.password == PASSWORD
    assert restore_inputs["recovery_key"] == fixture.recovery_key == RECOVERY_KEY
    assert restore_inputs["schema_version"] == LEGACY_SCHEMA_VERSION
    assert fixture.db_path.exists()
    assert fixture.keyring_path.exists()
    assert fixture.keyring_path.name == "vault.db.keyring.json"

    raw = snapshot_scope_and_grant_rows(fixture.db_path, fixture.db_key)
    assert raw["schema_version"] == LEGACY_SCHEMA_VERSION
    token_rows = {row["id"]: row for row in raw["agent_tokens"]}
    assert token_rows[TOKEN_IDS["all"]]["entry_limit"] is None
    assert token_rows[TOKEN_IDS["none"]]["entry_limit"] == "[]"
    assert json.loads(token_rows[TOKEN_IDS["selected"]]["entry_limit"]) == fixture.expected_limits[
        "selected"
    ]
    assert token_rows[TOKEN_IDS["revoked"]]["revoked_at"] is not None
    entry_rows = {row["id"]: row for row in raw["entries"]}
    assert entry_rows[ENTRY_IDS["open"]]["allowed_token_ids"] is None
    assert entry_rows[ENTRY_IDS["none"]]["allowed_token_ids"] == "[]"
    assert json.loads(entry_rows[ENTRY_IDS["sel_match"]]["allowed_token_ids"]) == [
        TOKEN_IDS["all"],
        TOKEN_IDS["selected"],
        TOKEN_IDS["revoked"],
    ]
    assert entry_rows[ENTRY_IDS["owner_mode"]]["allowed_modes"] == json.dumps({"owner_only": True})
    assert entry_rows[ENTRY_IDS["retired"]]["state"] == "retired"
    grants = {(row["token_id"], row["scope"]): row["revoked_at"] for row in raw["token_grants"]}
    assert grants[(TOKEN_IDS["all"], "create_entry")] is None
    assert grants[(TOKEN_IDS["all"], "update_entry_metadata")] is not None
    assert grants[(TOKEN_IDS["selected"], "rotate_secret")] is not None
    assert grants[(TOKEN_IDS["revoked"], "create_entry")] is None

    # Stored pre-e decisions encoded by the fixture.
    assert expected_discover("all", "open")
    assert not expected_discover("all", "owner_mode")
    assert not expected_hub("all", "owner_mode")
    assert expected_hub("all", "open")
    assert expected_fetch("all", "open")
    assert not expected_discover("none", "open")
    assert expected_discover("selected", "scoped_only")
    assert expected_fetch("selected", "scoped_only")
    assert not expected_hub("selected", "scoped_only")
    assert not expected_discover("revoked", "open")
    assert not expected_discover("all", "sel_mismatch")
    assert expected_hub("outside", "outside_match")
    assert not expected_discover("all", "retired")
    assert not expected_discover("all", "revoked_only")
    assert expected_applicable("outside", "outside_match", "update_entry_metadata") is True
    assert expected_applicable("all", "open", "update_entry_metadata") is False

    # The synthetic canary never sits in plaintext on disk.
    for path in (fixture.db_path, fixture.keyring_path):
        assert CANARY.encode() not in path.read_bytes()


def test_legacy_upgrade_real_reopen_preserves_stored_scope_grants_and_decisions(
    legacy_scope_vault: LegacyScopeFixture,
) -> None:
    fixture = legacy_scope_vault
    before = snapshot_scope_and_grant_rows(fixture.db_path, fixture.db_key)

    vault = Vault(fixture.db_path)
    assert vault.locked
    vault.unlock(fixture.password)
    try:
        assert not vault.locked
        tokens = {token.id: token for token in vault.list_tokens()}
        assert set(tokens) == set(fixture.token_ids.values())
        for token_key, token_id in fixture.token_ids.items():
            token = tokens[token_id]
            assert getattr(token, "entry_scope", None) == fixture.expected_scopes[token_key], (
                f"legacy token {token_key} scope changed on upgrade or missing entry_scope"
            )
            assert token.entry_limit == fixture.expected_limits[token_key]
            assert token.grants == fixture.expected_grants[token_key]
            assert token.grants == {scope: EXPECTED_GRANTS[token_key].get(scope, False)
                                    for scope in SCOPES}

        after_open = snapshot_scope_and_grant_rows(fixture.db_path, fixture.db_key)
        assert after_open["agent_tokens"] == before["agent_tokens"]
        assert after_open["entries"] == before["entries"]
        assert after_open["token_grants"] == before["token_grants"]
        assert after_open["schema_version"] >= LEGACY_SCHEMA_VERSION

        tokens_module: Any = __import__("password_hub.tokens", fromlist=["access_preview"])
        assert hasattr(tokens_module, "access_preview"), "access_preview is not implemented"
        access_preview = tokens_module.access_preview
        token_store = vault._get_tokens()
        for token_key, token_id in fixture.token_ids.items():
            token = vault.get_token(token_id)
            for entry_key, entry_id in fixture.entry_ids.items():
                entry = vault.get_entry(entry_id)
                assert token_store.can_access_entry(token, entry) is expected_discover(
                    token_key, entry_key
                )
                preview = access_preview(token, entry)
                raw_preview = str(preview)
                assert CANARY not in raw_preview
                assert preview["discover"] is expected_discover(token_key, entry_key), (
                    token_key,
                    entry_key,
                )
                assert preview["hub"] is expected_hub(token_key, entry_key), (token_key, entry_key)
                assert preview["fetch"] is expected_fetch(token_key, entry_key), (
                    token_key,
                    entry_key,
                )
                for scope in SCOPES:
                    grant_state = preview["grants"][scope]
                    assert grant_state["granted"] is fixture.expected_grants[token_key][scope]
                    if scope == "create_entry":
                        assert grant_state["applicable"] is None
                    else:
                        assert grant_state["applicable"] is expected_applicable(
                            token_key, entry_key, scope
                        ), (token_key, entry_key, scope)

        # Existing runtime discovery matches the upgraded interpretation.
        for token_key, raw_token in fixture.raw_tokens.items():
            if token_key == "revoked":
                with pytest.raises(TokenError):
                    vault.authenticate_token(raw_token)
                continue
            hits = vault.agent_search(raw_token, "", source_address="127.0.0.1")
            visible_ids = {entry.id for entry in hits}
            expected_ids = {
                fixture.entry_ids[entry_key]
                for entry_key in fixture.entry_ids
                if expected_discover(token_key, entry_key)
            }
            assert visible_ids == expected_ids, token_key
    finally:
        vault.lock()

    # A real second re-open keeps the same interpretation and stored data.
    reopened = Vault(fixture.db_path)
    reopened.unlock(fixture.password)
    try:
        again = {token.id: token for token in reopened.list_tokens()}
        for token_key, token_id in fixture.token_ids.items():
            token = again[token_id]
            assert getattr(token, "entry_scope", None) == fixture.expected_scopes[token_key]
            assert token.entry_limit == fixture.expected_limits[token_key]
            assert token.grants == fixture.expected_grants[token_key]
        final = snapshot_scope_and_grant_rows(fixture.db_path, fixture.db_key)
        assert final["agent_tokens"] == before["agent_tokens"]
        assert final["entries"] == before["entries"]
        assert final["token_grants"] == before["token_grants"]
    finally:
        reopened.lock()


# ---- new token scope defaults / explicit modes / malformed ---------------


def test_new_token_scope_defaults_explicit_modes_and_malformed_fail_closed(
    tmp_path: Path,
) -> None:
    vault, _ = Vault.create(tmp_path / "vault.db", PASSWORD)
    entry_one = make_entry(vault, "Scope One")
    entry_two = make_entry(vault, "Scope Two")
    try:
        db = vault._require_unlocked()
        activity_before = len(vault.list_activity(limit=1000))

        omitted, omitted_raw = vault.create_token("omitted")
        null_limit, null_raw = vault.create_token("null-limit", entry_limit=None)
        empty_limit, empty_raw = vault.create_token("empty-limit", entry_limit=[])
        for token, raw in (
            (omitted, omitted_raw),
            (null_limit, null_raw),
            (empty_limit, empty_raw),
        ):
            assert getattr(token, "entry_scope", None) == SELECTED_SCOPE
            assert token.entry_limit == []
            stored = db.query_one("SELECT entry_limit FROM agent_tokens WHERE id = ?", (token.id,))
            assert stored["entry_limit"] == "[]"
            assert vault.agent_search(raw, "", source_address=AUTH_IP) == []
            with pytest.raises(NotFoundError):
                vault.agent_get_entry(raw, entry_one.id, source_address=AUTH_IP)
            with pytest.raises(NotFoundError):
                vault.agent_get_entry(raw, entry_two.id, source_address=AUTH_IP)

        broad, broad_raw = vault.create_token("broad", entry_scope=BROAD_SCOPE)
        assert getattr(broad, "entry_scope", None) == BROAD_SCOPE
        assert broad.entry_limit is None
        stored_broad = db.query_one(
            "SELECT entry_limit FROM agent_tokens WHERE id = ?", (broad.id,)
        )
        assert stored_broad["entry_limit"] is None
        visible = {e.id for e in vault.agent_search(broad_raw, "", source_address=AUTH_IP)}
        assert visible == {entry_one.id, entry_two.id}

        broad_empty, _ = vault.create_token(
            "broad-empty", entry_scope=BROAD_SCOPE, entry_limit=[]
        )
        assert getattr(broad_empty, "entry_scope", None) == BROAD_SCOPE
        assert broad_empty.entry_limit is None

        selected, selected_raw = vault.create_token("selected", entry_limit=[entry_one.id])
        assert getattr(selected, "entry_scope", None) == SELECTED_SCOPE
        assert selected.entry_limit == [entry_one.id]
        assert {e.id for e in vault.agent_search(selected_raw, "", source_address=AUTH_IP)} == {
            entry_one.id
        }
        with pytest.raises(NotFoundError):
            vault.agent_get_entry(selected_raw, entry_two.id, source_address=AUTH_IP)

        explicit_selected, explicit_raw = vault.create_token(
            "explicit-selected", entry_scope=SELECTED_SCOPE, entry_limit=[entry_two.id]
        )
        assert getattr(explicit_selected, "entry_scope", None) == SELECTED_SCOPE
        assert explicit_selected.entry_limit == [entry_two.id]
        assert {e.id for e in vault.agent_search(explicit_raw, "", source_address=AUTH_IP)} == {
            entry_two.id
        }

        explicit_empty, explicit_empty_raw = vault.create_token(
            "explicit-empty", entry_scope=SELECTED_SCOPE, entry_limit=[]
        )
        assert explicit_empty.entry_limit == []
        assert vault.agent_search(explicit_empty_raw, "", source_address=AUTH_IP) == []

        activity_after_valid = len(vault.list_activity(limit=1000))
        assert activity_after_valid > activity_before
        with pytest.raises(ValidationError):
            vault.create_token("contradict", entry_scope=BROAD_SCOPE, entry_limit=[entry_one.id])
        for index, bad_scope in enumerate(
            ("", "all", "ALL_ACTIVE", "selected-only", " broad ", 1, True, ["all_active"])
        ):
            with pytest.raises(ValidationError):
                # Deliberately malformed runtime input; test the validation boundary.
                vault.create_token(f"bad-scope-{index}", entry_scope=cast(Any, bad_scope))
        for index, bad_limit in enumerate((entry_one.id, 42, {"id": entry_one.id})):
            with pytest.raises(ValidationError):
                vault.create_token(f"bad-limit-{index}", entry_limit=cast(Any, bad_limit))
        with pytest.raises(ValidationError):
            vault.create_token("bad-element", entry_limit=cast(Any, [123]))

        # Rejected malformed submissions created no tokens and no audit rows.
        names = {t.name for t in vault.list_tokens()}
        assert not any(name.startswith("bad-") for name in names)
        assert "contradict" not in names
        assert len(vault.list_activity(limit=1000)) == activity_after_valid
    finally:
        vault.lock()

    # Owner API contract: restrictive default, explicit broad, contradiction rejected.
    client = _owner_api_client(tmp_path / "api")
    try:
        assert isinstance(client.app, FastAPI)
        state_vault = client.app.state.hub.vault
        entry = make_entry(state_vault, "Owner API Entry")
        default_resp = client.post("/api/v1/tokens", json={"name": "api-default"})
        assert default_resp.status_code == 201
        default_body = default_resp.json()["token"]
        assert default_body["entry_scope"] == SELECTED_SCOPE
        assert default_body["entry_limit"] == []
        api_raw = default_resp.json()["raw_token"]
        assert state_vault.agent_search(api_raw, "", source_address=AUTH_IP) == []

        broad_resp = client.post(
            "/api/v1/tokens", json={"name": "api-broad", "entry_scope": BROAD_SCOPE}
        )
        assert broad_resp.status_code == 201
        assert broad_resp.json()["token"]["entry_scope"] == BROAD_SCOPE
        assert broad_resp.json()["token"]["entry_limit"] is None
        assert {e.id for e in state_vault.agent_search(
            broad_resp.json()["raw_token"], "", source_address=AUTH_IP
        )} == {entry.id}

        selected_resp = client.post(
            "/api/v1/tokens", json={"name": "api-selected", "entry_limit": [entry.id]}
        )
        assert selected_resp.status_code == 201
        assert selected_resp.json()["token"]["entry_scope"] == SELECTED_SCOPE
        assert selected_resp.json()["token"]["entry_limit"] == [entry.id]

        contradiction = client.post(
            "/api/v1/tokens",
            json={"name": "api-bad", "entry_scope": BROAD_SCOPE, "entry_limit": [entry.id]},
        )
        assert contradiction.status_code == 400
        assert contradiction.json()["error"]["code"] == "VALIDATION_ERROR"
        malformed = client.post(
            "/api/v1/tokens", json={"name": "api-malformed", "entry_scope": "everything"}
        )
        assert malformed.status_code == 400
        assert malformed.json()["error"]["code"] == "VALIDATION_ERROR"
        listed = client.get("/api/v1/tokens")
        assert listed.status_code == 200
        for token_json in listed.json()["tokens"]:
            assert token_json["entry_scope"] in {SELECTED_SCOPE, BROAD_SCOPE}
    finally:
        client.close()


# ---- web entry ACL preservation + web token scope defaults ---------------


def test_web_entry_acl_preserves_exact_restriction_and_token_scope_forms(
    tmp_path: Path,
) -> None:
    app = create_app(
        config=AppConfig(
            db_path=tmp_path / "vault.db",
            secure_cookies=False,
            login_per_ip_per_minute=0,
        )
    )
    client, csrf = _website_client(app)
    try:
        vault = app.state.hub.vault
        active_one, _raw1 = vault.create_token("active-one", entry_scope=BROAD_SCOPE)
        active_two, _raw2 = vault.create_token("active-two", entry_scope=BROAD_SCOPE)
        revoked, _revoked_raw = vault.create_token("revoked-token", entry_scope=BROAD_SCOPE)
        vault.revoke_token(revoked.id)

        restricted = make_entry(
            vault, "Web Restricted", allowed_token_ids=[active_one.id]
        )
        revoked_only = make_entry(
            vault, "Web Revoked Only", allowed_token_ids=[revoked.id]
        )
        empty = make_entry(vault, "Web Empty", allowed_token_ids=[])
        mixed = make_entry(
            vault, "Web Mixed", allowed_token_ids=[active_one.id, revoked.id]
        )

        # 1. Normal browser edit of a restricted entry with no explicit scope
        #    marker and its rendered hidden marker: unchecked selection must not
        #    widen (only explicit all_active may clear a restriction).
        resp = client.post(
            f"/entries/{restricted.id}/edit",
            data=_entry_edit_form(
                vault.get_entry(restricted.id),
                csrf,
                original_allowed_token_ids=active_one.id,
            ),
            follow_redirects=False,
        )
        assert resp.status_code == 303, resp.text
        assert vault.get_entry(restricted.id).allowed_token_ids == [active_one.id]

        # 2. Tampered hidden snapshot cannot widen either.
        resp = client.post(
            f"/entries/{restricted.id}/edit",
            data=_entry_edit_form(
                vault.get_entry(restricted.id),
                csrf,
                original_allowed_token_ids=active_two.id,
            ),
            follow_redirects=False,
        )
        assert resp.status_code == 303, resp.text
        assert vault.get_entry(restricted.id).allowed_token_ids == [active_one.id]

        # 3. Revoked-only restriction survives a marker-less legacy edit verbatim.
        resp = client.post(
            f"/entries/{revoked_only.id}/edit",
            data=_entry_edit_form(vault.get_entry(revoked_only.id), csrf),
            follow_redirects=False,
        )
        assert resp.status_code == 303, resp.text
        assert vault.get_entry(revoked_only.id).allowed_token_ids == [revoked.id]

        # 4. Explicit selected_only with the rendered (empty) active subset
        #    preserves revoked-only verbatim.
        resp = client.post(
            f"/entries/{revoked_only.id}/edit",
            data=_entry_edit_form(
                vault.get_entry(revoked_only.id),
                csrf,
                token_scope=SELECTED_SCOPE,
                original_allowed_token_ids="",
            ),
            follow_redirects=False,
        )
        assert resp.status_code == 303, resp.text
        assert vault.get_entry(revoked_only.id).allowed_token_ids == [revoked.id]

        # 5. Empty [] restriction survives no-marker and explicit selected-only
        #    submissions that stay empty.
        resp = client.post(
            f"/entries/{empty.id}/edit",
            data=_entry_edit_form(
                vault.get_entry(empty.id),
                csrf,
                token_scope=SELECTED_SCOPE,
                original_allowed_token_ids="",
            ),
            follow_redirects=False,
        )
        assert resp.status_code == 303, resp.text
        assert vault.get_entry(empty.id).allowed_token_ids == []

        # 6. Explicit all_active clears a restricted entry.
        resp = client.post(
            f"/entries/{restricted.id}/edit",
            data=_entry_edit_form(
                vault.get_entry(restricted.id),
                csrf,
                token_scope=BROAD_SCOPE,
                original_allowed_token_ids=active_one.id,
            ),
            follow_redirects=False,
        )
        assert resp.status_code == 303, resp.text
        assert vault.get_entry(restricted.id).allowed_token_ids is None

        # Re-restrict for the remaining cases.
        vault.update_entry(
            restricted.id,
            expected_revision=vault.get_entry(restricted.id).revision,
            allowed_token_ids=[active_one.id],
        )

        # 7. Explicit selected_only with all boxes unchecked restricts to none
        #    ([]), not "allow all".
        resp = client.post(
            f"/entries/{restricted.id}/edit",
            data=_entry_edit_form(
                vault.get_entry(restricted.id),
                csrf,
                token_scope=SELECTED_SCOPE,
                original_allowed_token_ids=active_one.id,
            ),
            follow_redirects=False,
        )
        assert resp.status_code == 303, resp.text
        assert vault.get_entry(restricted.id).allowed_token_ids == []

        # 8. Untouched selected subset preserves revoked-only entries in a
        #    mixed stored list verbatim.
        resp = client.post(
            f"/entries/{mixed.id}/edit",
            data=_entry_edit_form(
                vault.get_entry(mixed.id),
                csrf,
                token_scope=SELECTED_SCOPE,
                allowed_token_ids=[active_one.id],
                original_allowed_token_ids=active_one.id,
            ),
            follow_redirects=False,
        )
        assert resp.status_code == 303, resp.text
        assert vault.get_entry(mixed.id).allowed_token_ids == [active_one.id, revoked.id]

        # 9. Malformed scope marker fails closed and never widens.
        resp = client.post(
            f"/entries/{mixed.id}/edit",
            data=_entry_edit_form(
                vault.get_entry(mixed.id),
                csrf,
                token_scope="all",
                original_allowed_token_ids=active_one.id,
            ),
            follow_redirects=False,
        )
        assert resp.status_code == 400
        assert vault.get_entry(mixed.id).allowed_token_ids == [active_one.id, revoked.id]

        # 10. Explicit selected_only replaces the checked set.
        resp = client.post(
            f"/entries/{mixed.id}/edit",
            data=_entry_edit_form(
                vault.get_entry(mixed.id),
                csrf,
                token_scope=SELECTED_SCOPE,
                allowed_token_ids=[active_two.id],
                original_allowed_token_ids=active_one.id,
            ),
            follow_redirects=False,
        )
        assert resp.status_code == 303, resp.text
        assert vault.get_entry(mixed.id).allowed_token_ids == [active_two.id]

        # ---- token create web form ----------------------------------------
        before_names = {token.name for token in vault.list_tokens()}
        default_resp = client.post(
            "/tokens", data={"csrf_token": csrf, "name": "web-default"}
        )
        assert default_resp.status_code == 201
        default_token = next(t for t in vault.list_tokens() if t.name == "web-default")
        assert getattr(default_token, "entry_scope", None) == SELECTED_SCOPE
        assert default_token.entry_limit == []

        broad_resp = client.post(
            "/tokens",
            data={"csrf_token": csrf, "name": "web-broad", "entry_scope": BROAD_SCOPE},
        )
        assert broad_resp.status_code == 201
        broad_token = next(t for t in vault.list_tokens() if t.name == "web-broad")
        assert getattr(broad_token, "entry_scope", None) == BROAD_SCOPE
        assert broad_token.entry_limit is None

        selected_resp = client.post(
            "/tokens",
            data={
                "csrf_token": csrf,
                "name": "web-selected",
                "entry_scope": SELECTED_SCOPE,
                "entry_limit": [active_two.id],
            },
        )
        assert selected_resp.status_code == 201
        selected_token = next(t for t in vault.list_tokens() if t.name == "web-selected")
        assert selected_token.entry_limit == [active_two.id]

        contradiction = client.post(
            "/tokens",
            data={
                "csrf_token": csrf,
                "name": "web-contradiction",
                "entry_scope": BROAD_SCOPE,
                "entry_limit": [active_two.id],
            },
        )
        assert contradiction.status_code == 400
        malformed = client.post(
            "/tokens",
            data={"csrf_token": csrf, "name": "web-malformed", "entry_scope": "all"},
        )
        assert malformed.status_code == 400
        after_names = {token.name for token in vault.list_tokens()}
        assert after_names == before_names | {
            "web-default",
            "web-broad",
            "web-selected",
        }
    finally:
        client.close()


# ---- revision conflicts + authorization ----------------------------------


def test_stale_revision_wording_authorized_and_generic_unauthorized(tmp_path: Path) -> None:
    app, vault = make_full_app(tmp_path)
    entry = make_entry(vault, "Revision Entry")
    other = make_entry(vault, "Revision Other")
    maint, maint_raw = vault.create_token(
        "revision-maint",
        entry_scope=BROAD_SCOPE,
        grants=["update_entry_metadata", "rotate_secret", "request_retirement"],
    )
    outsider, outsider_raw = vault.create_token(
        "revision-outsider",
        entry_limit=[other.id],
        grants=["update_entry_metadata", "rotate_secret"],
    )
    plain, plain_raw = vault.create_token("revision-plain", entry_scope=BROAD_SCOPE)

    async def scenario() -> None:
        async with running(app):
            async with mcp_session(app, maint_raw) as client:
                stale_first = await client.call_tool(
                    "update_entry_metadata",
                    {
                        "entry": entry.id,
                        "metadata": {"description": "must not apply"},
                        "expected_revision": 2,
                    },
                )
                text_first = tool_text(stale_first)
                assert stale_first.is_error
                assert "wrong revision: the current revision is 1" in text_first, text_first
                assert CANARY not in text_first
                assert vault.get_entry(entry.id).description == "Revision Entry description"

                stale_rotate = await client.call_tool(
                    "rotate_secret",
                    {"entry": entry.id, "field": "token", "expected_revision": 2},
                )
                assert stale_rotate.is_error
                assert "wrong revision: the current revision is 1" in tool_text(stale_rotate)

                # Unauthorized (no grant): generic GRANT_DENIED, no revision detail.
                async with mcp_session(app, plain_raw) as plain_client:
                    denied = await plain_client.call_tool(
                        "update_entry_metadata",
                        {
                            "entry": entry.id,
                            "metadata": {"description": "nope"},
                            "expected_revision": 2,
                        },
                    )
                    denied_text = tool_text(denied)
                    assert denied.is_error
                    assert "GRANT_DENIED" in denied_text
                    assert "wrong revision" not in denied_text
                    assert "current revision" not in denied_text

                # Authorized grant but entry outside the token scope: generic
                # not-found without revision or existence leaks.
                async with mcp_session(app, outsider_raw) as outsider_client:
                    hidden = await outsider_client.call_tool(
                        "update_entry_metadata",
                        {
                            "entry": entry.id,
                            "metadata": {"description": "nope"},
                            "expected_revision": 2,
                        },
                    )
                    hidden_text = tool_text(hidden)
                    assert hidden.is_error
                    assert "wrong revision" not in hidden_text
                    assert "current revision" not in hidden_text
                    assert "NOT_FOUND" in hidden_text
                    assert "Revision Entry" not in hidden_text
                    rotate_hidden = await outsider_client.call_tool(
                        "rotate_secret",
                        {"entry": entry.id, "field": "token", "expected_revision": 1},
                    )
                    assert rotate_hidden.is_error
                    assert "wrong revision" not in tool_text(rotate_hidden)
                    get_hidden = await outsider_client.call_tool(
                        "get_entry", {"entry": entry.id}
                    )
                    assert get_hidden.is_error
                    assert "NOT_FOUND" in tool_text(get_hidden)

            # Fresh N: authorized owner writes bump the revision, stale MCP/owner
            # requests report the new server-read actual revision.
            updated = vault.update_entry(
                entry.id, expected_revision=1, description="Revision N second"
            )
            assert updated.revision == 2
            updated = vault.update_entry(
                entry.id, expected_revision=2, description="Revision N third"
            )
            assert updated.revision == 3

            async with mcp_session(app, maint_raw) as client:
                stale_fresh = await client.call_tool(
                    "update_entry_metadata",
                    {
                        "entry": entry.id,
                        "metadata": {"description": "must not apply again"},
                        "expected_revision": 1,
                    },
                )
                assert stale_fresh.is_error
                assert "wrong revision: the current revision is 3" in tool_text(stale_fresh)
                assert vault.get_entry(entry.id).description == "Revision N third"

    asyncio.run(scenario())

    # Owner API stale revision wording and details (authorized owner only).
    app_owner = create_app(
        config=AppConfig(
            db_path=tmp_path / "owner-api.db",
            secure_cookies=False,
            login_per_ip_per_minute=0,
        )
    )
    client = TestClient(app_owner, client=("127.0.0.1", 55001))
    try:
        client.post(
            "/api/v1/bootstrap",
            json={"password": PASSWORD, "confirm_recovery_key_stored": True},
        )
        sign_in = client.post("/api/v1/auth/unlock", json={"password": PASSWORD})
        csrf = sign_in.json()["csrf_token"]
        client.headers.update({CSRF: csrf})
        created = client.post(
            "/api/v1/entries",
            json={
                "name": "Owner Revision Entry",
                "entry_type": "api_key_or_token",
                "fields": _api_fields(),
            },
        )
        assert created.status_code == 201, created.text
        owner_entry = created.json()["entry"]
        assert owner_entry["revision"] == 1
        stale = client.patch(
            f"/api/v1/entries/{owner_entry['id']}",
            json={"expected_revision": 2, "description": "stale owner write"},
        )
        assert stale.status_code == 409
        error = stale.json()["error"]
        assert error["code"] == "CONFLICT"
        assert error["message"] == "wrong revision: the current revision is 1"
        assert error["details"]["expected"] == 2
        assert error["details"]["actual"] == 1
        success = client.patch(
            f"/api/v1/entries/{owner_entry['id']}",
            json={"expected_revision": 1, "description": "owner write two"},
        )
        assert success.status_code == 200, success.text
        assert success.json()["entry"]["revision"] == 2
        stale_again = client.patch(
            f"/api/v1/entries/{owner_entry['id']}",
            json={"expected_revision": 1, "description": "stale owner write two"},
        )
        assert stale_again.status_code == 409
        assert stale_again.json()["error"]["message"] == "wrong revision: the current revision is 2"
        retire_stale = client.post(
            f"/api/v1/entries/{owner_entry['id']}/retire",
            json={"expected_revision": 1},
        )
        assert retire_stale.status_code == 409
        assert (
            retire_stale.json()["error"]["message"] == "wrong revision: the current revision is 2"
        )
        assert client.get(
            f"/api/v1/entries/{owner_entry['id']}"
        ).json()["entry"]["state"] == "active"
    finally:
        client.close()

    assert maint.id and outsider.id and plain.id


# ---- no partial writes / stale tickets / stale requests ------------------


def test_no_partial_writes_stale_tickets_and_stale_requests(tmp_path: Path) -> None:
    app, vault = make_full_app(tmp_path)
    entry = make_entry(vault, "Atomic Entry")
    entry_b = make_entry(vault, "Eligibility Entry")
    entry_c = make_entry(vault, "Out Of Scope Entry")
    maint, maint_raw = vault.create_token(
        "atomic-maint",
        entry_scope=BROAD_SCOPE,
        grants=["update_entry_metadata", "rotate_secret", "request_retirement"],
    )
    rotator, rotator_raw = vault.create_token(
        "atomic-rotator", entry_scope=BROAD_SCOPE, grants=["rotate_secret"]
    )
    requester, requester_raw = vault.create_token(
        "atomic-requester", entry_scope=BROAD_SCOPE, grants=["request_retirement"]
    )

    def _secret_value(entry_id: str) -> str:
        fresh = vault.get_entry(entry_id, reveal_secrets=True)
        return str(next(f for f in fresh.fields if f.label == "token").value)

    def _version_count(entry_id: str) -> int:
        db = vault._require_unlocked()
        row = db.query_one(
            "SELECT COUNT(*) AS c FROM field_versions v JOIN fields f ON f.id = v.field_id "
            "WHERE f.entry_id = ? AND f.label = 'token'",
            (entry_id,),
        )
        return int(row["c"])

    async def scenario() -> None:
        async with running(app):
            # 1. Stale metadata update: no partial write, no success audit.
            db = vault._require_unlocked()
            ok_before = db.query_one(
                "SELECT COUNT(*) AS c FROM activity WHERE action = 'update_entry_metadata' "
                "AND outcome = 'ok'"
            )["c"]
            async with mcp_session(app, maint_raw) as client:
                stale = await client.call_tool(
                    "update_entry_metadata",
                    {
                        "entry": entry.id,
                        "metadata": {
                            "aliases": ["partial alias"],
                            "description": "partial description",
                            "usage_notes": "partial usage",
                            "ip_address": "203.0.113.9",
                        },
                        "expected_revision": 2,
                    },
                )
                assert stale.is_error
                assert "wrong revision: the current revision is 1" in tool_text(stale)
                stored = vault.get_entry(entry.id, reveal_secrets=True)
                assert stored.aliases == ["Atomic Entry alias"]
                assert stored.description == "Atomic Entry description"
                assert stored.usage_notes == "Atomic Entry usage notes"
                assert stored.revision == 1
                assert all(f.label != "ip_address" for f in stored.fields)
                ok_after = db.query_one(
                    "SELECT COUNT(*) AS c FROM activity WHERE action = 'update_entry_metadata' "
                    "AND outcome = 'ok'"
                )["c"]
                assert ok_after == ok_before

                # 2. Pending rotation ticket created at revision 1 becomes stale.
                issued = await client.call_tool(
                    "rotate_secret",
                    {"entry": entry.id, "field": "token", "expected_revision": 1},
                )
                assert not issued.is_error, tool_text(issued)
                path = json.loads(tool_text(issued))["deposit_url"].split("http://hub", 1)[-1]

            vault.update_entry(
                entry.id, expected_revision=1, description="Atomic Entry moved to rev 2"
            )
            async with raw_client(app) as http:
                refused = await http.post(path, json={"value": ROTATED})
                assert refused.status_code == 409, refused.text
                body = refused.json()
                assert body["error"]["code"] == "CONFLICT"
                assert body["error"]["message"] == "wrong revision: the current revision is 2"
                assert ROTATED not in refused.text
                burned = await http.post(path, json={"value": ROTATED})
                assert burned.status_code == 410
                assert burned.json()["error"]["code"] == "DEPOSIT_GONE"
            assert _secret_value(entry.id) == CANARY
            assert vault.get_entry(entry.id).revision == 2
            assert _version_count(entry.id) == 1

            # 3. Grant-revoked ticket is permanently dead even after re-grant.
            async with mcp_session(app, rotator_raw) as client:
                issued = await client.call_tool(
                    "rotate_secret",
                    {"entry": entry.id, "field": "token", "expected_revision": 2},
                )
                assert not issued.is_error, tool_text(issued)
                path_grant = json.loads(tool_text(issued))["deposit_url"].split(
                    "http://hub", 1
                )[-1]
            vault.set_token_grants(rotator.id, {"rotate_secret": False})
            vault.set_token_grants(rotator.id, {"rotate_secret": True})
            async with raw_client(app) as http:
                dead = await http.post(path_grant, json={"value": ROTATED})
                assert dead.status_code == 410
                assert dead.json()["error"]["code"] == "DEPOSIT_GONE"
            assert _secret_value(entry.id) == CANARY
            assert vault.get_entry(entry.id).revision == 2
            assert _version_count(entry.id) == 1

            # 4. Entry-scope removal at redeem is uniform and durable across
            #    restoration of the entry restriction.
            scoped, scoped_raw = vault.create_token(
                "atomic-scoped", entry_limit=[entry_c.id], grants=["rotate_secret"]
            )
            async with mcp_session(app, scoped_raw) as client:
                issued = await client.call_tool(
                    "rotate_secret",
                    {
                        "entry": entry_c.id,
                        "field": "token",
                        "expected_revision": vault.get_entry(entry_c.id).revision,
                    },
                )
                assert not issued.is_error, tool_text(issued)
                path_scope = json.loads(tool_text(issued))["deposit_url"].split(
                    "http://hub", 1
                )[-1]
            vault.update_entry(
                entry_c.id,
                expected_revision=vault.get_entry(entry_c.id).revision,
                allowed_token_ids=[],
            )
            async with raw_client(app) as http:
                out_of_scope = await http.post(path_scope, json={"value": ROTATED})
                assert out_of_scope.status_code == 410
                assert out_of_scope.json()["error"]["code"] == "DEPOSIT_GONE"
            vault.update_entry(
                entry_c.id,
                expected_revision=vault.get_entry(entry_c.id).revision,
                allowed_token_ids=[scoped.id],
            )
            async with raw_client(app) as http:
                still_dead = await http.post(path_scope, json={"value": ROTATED})
                assert still_dead.status_code == 410
            assert _secret_value(entry_c.id) == CANARY
            assert _version_count(entry_c.id) == 1

            # 5. Retirement approval: eligible stale request reports actual
            #    revision and mutates nothing; ineligible request stays generic
            #    without revision detail, even when the entry is also stale.
            async with mcp_session(app, requester_raw) as client:
                filed = await client.call_tool(
                    "request_retirement", {"entry": entry_b.id, "reason": "stale"}
                )
                assert not filed.is_error, tool_text(filed)
                request_id = json.loads(tool_text(filed))["request_id"]
            vault.update_entry(
                entry_b.id,
                expected_revision=1,
                description="Eligibility Entry stale revision",
            )
            with pytest.raises(Exception) as excinfo:
                vault.maintenance.decide_retirement(request_id, approve=True)
            stale_message = str(excinfo.value)
            assert "wrong revision: the current revision is 2" in stale_message, stale_message
            request_row = vault.maintenance.get_retirement_request(request_id)
            assert request_row.status == "pending"
            assert vault.get_entry(entry_b.id).state == "active"
            assert vault.get_entry(entry_b.id).revision == 2

            # Revoke the requester grant; approval must be generic and must not
            # include the current revision even though the request is stale.
            vault.set_token_grants(requester.id, {"request_retirement": False})
            with pytest.raises(Exception) as ineligible:
                vault.maintenance.decide_retirement(request_id, approve=True)
            ineligible_text = str(ineligible.value)
            assert "wrong revision" not in ineligible_text
            assert "current revision" not in ineligible_text
            assert " 2" not in ineligible_text
            # Re-granting cannot bypass the stale revision check either.
            vault.set_token_grants(requester.id, {"request_retirement": True})
            with pytest.raises(Exception) as regranted:
                vault.maintenance.decide_retirement(request_id, approve=True)
            assert "wrong revision: the current revision is 2" in str(regranted.value)
            assert vault.get_entry(entry_b.id).state == "active"
            assert vault.maintenance.get_retirement_request(request_id).status == "pending"
            assert CANARY not in stale_message
            assert CANARY not in ineligible_text

    asyncio.run(scenario())
    assert maint.id and rotator.id and requester.id


# ---- canary leak guard ----------------------------------------------------


def test_canary_never_leaks_through_scope_errors_activity_or_list_pages(tmp_path: Path) -> None:
    app, vault = make_full_app(tmp_path)
    entry = make_entry(vault, "Leak Guard Entry", secret=CANARY)
    other = make_entry(vault, "Leak Guard Other")
    helper_token, helper_raw = vault.create_token(
        "leak-helper",
        entry_limit=[other.id],
        grants=["update_entry_metadata", "rotate_secret"],
    )
    other_token, other_raw = vault.create_token("leak-other", entry_scope=BROAD_SCOPE)

    async def scenario() -> None:
        async with running(app), mcp_session(app, helper_raw) as client:
            results = [
                await client.call_tool("search", {"query": ""}),
                await client.call_tool("get_entry", {"entry": entry.id}),
                await client.call_tool(
                    "update_entry_metadata",
                    {
                        "entry": entry.id,
                        "metadata": {"description": "x"},
                        "expected_revision": 1,
                    },
                ),
                await client.call_tool(
                    "rotate_secret",
                    {"entry": entry.id, "field": "token", "expected_revision": 1},
                ),
            ]
            for result in results:
                assert CANARY not in tool_text(result)
            async with mcp_session(app, other_raw) as other_client:
                use = await other_client.call_tool(
                    "use_secret",
                    {"entry": entry.name, "field": "token", "shell": "bash"},
                )
                assert not use.is_error, tool_text(use)
                assert CANARY not in tool_text(use)

    asyncio.run(scenario())

    tokens_module: Any = __import__("password_hub.tokens", fromlist=["access_preview"])
    if hasattr(tokens_module, "access_preview"):
        for token in vault.list_tokens():
            for candidate in vault.list_entries(include_retired=True):
                rendered = str(tokens_module.access_preview(token, candidate))
                assert CANARY not in rendered
    assert CANARY not in str(vault.list_tokens())
    assert CANARY not in str(vault.list_entries(include_retired=True))
    assert CANARY not in str(vault.list_activity(limit=1000))
    for path in (tmp_path / "vault.db", tmp_path / "vault.db.keyring.json"):
        assert CANARY.encode() not in path.read_bytes()
    assert helper_token.id and other_token.id
