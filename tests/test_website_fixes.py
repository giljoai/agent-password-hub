"""Regression tests for owner website fixes (synthetic data only)."""

from __future__ import annotations

import re
import time
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from password_hub.app import create_app
from password_hub.errors import ValidationError
from password_hub.hub_state import AppConfig
from password_hub.models import ImportProposal

PASSWORD = "correct horse battery staple"
SECRET = "SYNTH_FIX_SECRET_VALUE_1234567890"


def _client(tmp_path: Path, **overrides: Any) -> tuple[TestClient, Any]:
    kwargs: dict[str, Any] = {
        "db_path": tmp_path / "vault.db",
        "secure_cookies": False,
        "login_per_ip_per_minute": 0,
    }
    kwargs.update(overrides)
    app = create_app(config=AppConfig(**kwargs))
    return TestClient(app, client=("127.0.0.1", 55020)), app


def _sign_in(client: TestClient) -> str:
    setup = client.post(
        "/setup",
        data={"password": PASSWORD, "confirm_recovery_key_stored": "1"},
        follow_redirects=False,
    )
    assert setup.status_code == 201
    signed = client.post("/sign-in", data={"password": PASSWORD}, follow_redirects=False)
    assert signed.status_code == 303
    csrf = client.cookies.get("gph_csrf")
    assert csrf
    return csrf


def _entry_id(location: str) -> str:
    match = re.search(r"/entries/([0-9a-f-]+)", location)
    assert match
    return match.group(1)


def test_custom_field_parallel_arrays_stay_aligned(tmp_path: Path) -> None:
    client, app = _client(tmp_path)
    try:
        csrf = _sign_in(client)
        # Leading empty custom row must not shift the filled secret row's kind.
        created = client.post(
            "/entries",
            data={
                "csrf_token": csrf,
                "entry_type": "other",
                "name": "Aligned custom",
                "modes": "owner_only",
                "custom_label": ["", "api_token"],
                "custom_kind": ["plain", "secret"],
                "custom_value": ["", SECRET],
                "custom_desc": ["", "token description"],
            },
            follow_redirects=False,
        )
        assert created.status_code == 303, created.text
        entry = app.state.hub.vault.get_entry(
            _entry_id(created.headers["location"]), reveal_secrets=True
        )
        fields = {f.label: f for f in entry.fields}
        assert fields["api_token"].kind == "secret"
        assert fields["api_token"].value == SECRET
        assert fields["api_token"].description == "token description"

        # A crafted misaligned form cannot store a secret value as a plain field.
        crafted = client.post(
            "/entries",
            data={
                "csrf_token": csrf,
                "entry_type": "other",
                "name": "Crafted mismatch",
                "modes": "owner_only",
                "custom_label": ["", "misleading"],
                "custom_kind": ["plain", "secret"],
                "custom_value": [SECRET, "other value"],
                "custom_desc": ["", ""],
            },
            follow_redirects=False,
        )
        assert crafted.status_code == 400
        names = {e.name for e in app.state.hub.vault.list_entries()}
        assert "Crafted mismatch" not in names

        # Normal form with an empty placeholder row still works.
        normal = client.post(
            "/entries",
            data={
                "csrf_token": csrf,
                "entry_type": "other",
                "name": "Normal placeholder",
                "modes": "owner_only",
                "custom_label": ["label_a", ""],
                "custom_kind": ["secret", "plain"],
                "custom_value": ["value_a", ""],
                "custom_desc": ["desc_a", ""],
            },
            follow_redirects=False,
        )
        assert normal.status_code == 303, normal.text
        entry2 = app.state.hub.vault.get_entry(
            _entry_id(normal.headers["location"]), reveal_secrets=True
        )
        assert [(f.label, f.kind) for f in entry2.fields] == [("label_a", "secret")]
    finally:
        client.close()


def test_owner_only_types_reject_agent_modes_create_and_update(tmp_path: Path) -> None:
    client, app = _client(tmp_path)
    try:
        csrf = _sign_in(client)
        for entry_type, fields in (
            ("website_login", {"url": "https://x.test", "username": "u", "password": SECRET}),
            ("recovery_codes", {"codes": "AAAA-BBBB"}),
            ("secure_note", {"note": "text"}),
        ):
            for mode in ("hub", "fetch"):
                payload = {
                    "csrf_token": csrf,
                    "entry_type": entry_type,
                    "name": f"Owner only {entry_type} {mode}",
                    "modes": mode,
                }
                for label, value in fields.items():
                    payload[f"field__{entry_type}__{label}"] = value
                response = client.post("/entries", data=payload, follow_redirects=False)
                assert response.status_code == 400, (entry_type, mode, response.text)
                assert "owner_only" in response.text

        ok = client.post(
            "/entries",
            data={
                "csrf_token": csrf,
                "entry_type": "secure_note",
                "name": "Owner note ok",
                "modes": "owner_only",
                "field__secure_note__note": "note text",
            },
            follow_redirects=False,
        )
        assert ok.status_code == 303, ok.text
        entry_id = _entry_id(ok.headers["location"])

        with pytest.raises(ValidationError):
            app.state.hub.vault.update_entry(
                entry_id, expected_revision=1, allowed_modes={"hub"}
            )
        with pytest.raises(ValidationError):
            app.state.hub.vault.update_entry(
                entry_id, expected_revision=1, allowed_modes={"fetch"}
            )

        # UI catalog preselects owner_only and app.js disables agent modes.
        new_page = client.get("/entries/new")
        assert new_page.status_code == 200
        assert '"name": "secure_note"' in new_page.text
        assert '"owner_only": true' in new_page.text
        js = client.get("/static/app.js")
        assert "ownerOnly" in js.text
        assert "box.disabled = true" in js.text

        # Core store also enforces on create.
        with pytest.raises(ValidationError):
            app.state.hub.vault.create_entry(
                name="Direct owner only",
                entry_type="secure_note",
                fields=[{"label": "note", "kind": "secret", "value": "x"}],
                allowed_modes={"hub"},
            )
    finally:
        client.close()


def test_malformed_integer_form_values_return_400(tmp_path: Path) -> None:
    client, _app = _client(tmp_path)
    try:
        csrf = _sign_in(client)
        created = client.post(
            "/entries",
            data={
                "csrf_token": csrf,
                "entry_type": "secure_note",
                "name": "Int parse entry",
                "modes": "owner_only",
                "field__secure_note__note": "note",
            },
            follow_redirects=False,
        )
        assert created.status_code == 303
        entry_id = _entry_id(created.headers["location"])
        for path in (
            f"/entries/{entry_id}/edit",
            f"/entries/{entry_id}/retire",
            f"/entries/{entry_id}/reactivate",
        ):
            response = client.post(
                path,
                data={"csrf_token": csrf, "expected_revision": "not-a-number"},
                follow_redirects=False,
            )
            assert response.status_code == 400, (path, response.status_code)

        settings = client.post(
            "/settings",
            data={"csrf_token": csrf, "link_lifetime_seconds": "abc"},
            follow_redirects=False,
        )
        assert settings.status_code == 400
        assert "whole number" in settings.text
    finally:
        client.close()


def test_csrf_cookie_uses_configured_name(tmp_path: Path) -> None:
    client, _app = _client(tmp_path, csrf_cookie_name="custom_csrf")
    try:
        setup = client.post(
            "/setup",
            data={"password": PASSWORD, "confirm_recovery_key_stored": "1"},
            follow_redirects=False,
        )
        assert setup.status_code == 201
        client.post("/sign-in", data={"password": PASSWORD}, follow_redirects=False)
        token = client.cookies.get("custom_csrf")
        assert token
        created = client.post(
            "/entries",
            data={
                "csrf_token": token,
                "entry_type": "secure_note",
                "name": "Cfg cookie entry",
                "modes": "owner_only",
                "field__secure_note__note": "note",
            },
            follow_redirects=False,
        )
        assert created.status_code == 303, created.text
        page = client.get(created.headers["location"])
        assert token in page.text
        assert '<meta name="csrf-cookie-name" content="custom_csrf">' in page.text
        assert '<meta name="csrf-cookie-name" content="gph_csrf">' not in page.text
    finally:
        client.close()


def test_import_merge_chain_resolves_transitively(tmp_path: Path) -> None:
    client, app = _client(tmp_path)
    try:
        csrf = _sign_in(client)
        proposals = [
            ImportProposal(
                name="Prop A",
                entry_type="other",
                description="",
                fields={"field_a": "value_a"},
                metadata={"kind:field_a": "secret"},
            ),
            ImportProposal(
                name="Prop B",
                entry_type="other",
                description="",
                fields={"field_b": "value_b"},
                metadata={"kind:field_b": "secret"},
            ),
            ImportProposal(
                name="Prop C",
                entry_type="other",
                description="",
                fields={"field_c": "value_c"},
                metadata={"kind:field_c": "secret"},
            ),
        ]
        import_id = "mergechain0001"
        app.state.hub.import_proposals[import_id] = (proposals, time.time())
        confirm = client.post(
            f"/import/{import_id}/confirm",
            data={
                "csrf_token": csrf,
                "confirm": "1",
                "merge_into_0": "1",
                "merge_into_1": "2",
            },
        )
        assert confirm.status_code == 200, confirm.text
        entry = app.state.hub.vault.get_entry_by_name("Prop C", reveal_secrets=True)
        values = {f.label: f.value for f in entry.fields}
        assert values == {
            "field_a": "value_a",
            "field_b": "value_b",
            "field_c": "value_c",
        }
    finally:
        client.close()


def test_raw_token_response_has_no_store_header(tmp_path: Path) -> None:
    client, _app = _client(tmp_path)
    try:
        csrf = _sign_in(client)
        response = client.post(
            "/tokens",
            data={"csrf_token": csrf, "name": "Header token"},
            follow_redirects=False,
        )
        assert response.status_code == 201
        assert response.headers.get("cache-control") == "no-store"
    finally:
        client.close()



def test_entry_detail_shows_secret_exists_badge_and_four_star_placeholder(tmp_path: Path) -> None:
    client, app = _client(tmp_path)
    try:
        csrf = _sign_in(client)
        entry = app.state.hub.vault.create_entry(
            name="Secret badge test",
            entry_type="website_login",
            fields=[
                {"label": "url", "kind": "plain", "value": "https://example.test"},
                {"label": "username", "kind": "plain", "value": "alice"},
                {"label": "password", "kind": "secret", "value": SECRET},
            ],
        )
        detail = client.get(f"/entries/{entry.id}")
        assert detail.status_code == 200
        assert "badge-secret-present" in detail.text
        assert ">exists<" in detail.text
        assert ">****<" in detail.text
        assert SECRET not in detail.text

        # Edit form shows the explicit IP address field even for entries created before it existed.
        edit = client.get(f"/entries/{entry.id}/edit")
        assert edit.status_code == 200
        assert 'name="field__edit__ip_address"' in edit.text
        saved = client.post(
            f"/entries/{entry.id}/edit",
            data={
                "csrf_token": csrf,
                "expected_revision": str(entry.revision),
                "name": entry.name,
                "aliases": "",
                "description": entry.description,
                "usage_notes": "",
                "environment": "",
                "modes": "owner_only",
                "field__edit__url": "https://example.test",
                "field__edit__username": "alice",
                "field__edit__password": "",
                "field__edit__ip_address": "192.0.2.183",
            },
            follow_redirects=False,
        )
        assert saved.status_code == 303, saved.text
        updated = app.state.hub.vault.get_entry(entry.id, reveal_secrets=False)
        ip_field = next(f for f in updated.fields if f.label == "ip_address")
        assert ip_field.kind == "plain"
        assert ip_field.value == "192.0.2.183"
        assert "192.0.2.183" in client.get(f"/entries/{entry.id}").text
    finally:
        client.close()
