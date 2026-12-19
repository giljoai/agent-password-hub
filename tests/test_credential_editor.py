"""Owner website and browser tests for the credential editor (synthetic only).

The first three cases are existing contract witnesses that must stay green:
a blank edit preserves secrets, field identity and version history; owner-only
reveal still requires an authenticated, CSRF-protected, freshly re-authenticated
owner session; an untouched token restriction stays restricted.

The remaining cases cover the credential editor: duplicate
structure drafts, custom field ordering via a JSON label list (including legacy
labels with commas and older payloads without ``field_order``), add/remove with
retained secrets and history, transactional rollback on invalid order/kind,
untouched grant preservation (including revoked-only, empty and mid-edit
revocation), advisory guidance, the browser-only generator, reveal/hide/copy and
stale-response protection, dirty-state unload warning and browser-storage
hygiene. No synthetic canary text is ever printed by these tests.
"""

from __future__ import annotations

import json
import re
import socket
import threading
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import pytest
import uvicorn
from fastapi import FastAPI
from fastapi.testclient import TestClient
from playwright.sync_api import Browser, Page, Route, expect, sync_playwright

from password_hub.app import create_app
from password_hub.hub_state import AppConfig

PASSWORD = "correct horse battery staple"
CANARY = "SYNTH_EDITOR_CANARY_9f8e7d6c5b4a"
CANARY_TWO = "SYNTH_EDITOR_SECOND_9f8e7d6c5b4b"
ROTATED = "SYNTH_EDITOR_ROTATED_1122334455"
NEW_SECRET = "SYNTH_EDITOR_NEW_112233445566"
CSRF = "X-CSRF-Token"
ALLOWED_DISCLOSURE_IDS = {
    "disc-entry-details",
    "disc-entry-access",
    "disc-entry-custom",
    "disc-entry-custom-edit",
    "disc-entry-metadata",
    "disc-ssh-import",
    "disc-ssh-templates",
    "disc-ssh-settings",
    "disc-ssh-run",
    "disc-api-advanced",
    "disc-api-call",
    "disc-settings-limits",
    "disc-settings-startup",
    "disc-settings-password",
    "disc-settings-backup",
    "disc-settings-tls",
    "disc-token-scope",
    "disc-token-grants",
    "disc-token-permissions",
    "disc-import-help",
}


# ---- tiny HTML form reader (emulates what a browser submits) --------------


@dataclass
class _Option:
    value: str
    selected: bool
    disabled: bool


@dataclass
class _Select:
    name: str
    disabled: bool
    options: list[_Option] = field(default_factory=list)


@dataclass
class _Form:
    action: str = ""
    method: str = "post"
    pairs: list[tuple[str, str]] = field(default_factory=list)


class _FormParser(HTMLParser):
    """Collect the named controls of one <form> the way a browser would."""

    def __init__(self, form_id: str = "entry-form") -> None:
        super().__init__(convert_charrefs=True)
        self.form_id = form_id
        self.form = _Form()
        self._in_target = False
        self._form_depth = 0
        self._textarea_name: str | None = None
        self._textarea_disabled = False
        self._textarea_data: list[str] = []
        self._select: _Select | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr = {k: (v if v is not None else "") for k, v in attrs}
        if tag == "form":
            if not self._in_target and attr.get("id") == self.form_id:
                self._in_target = True
                self._form_depth = 1
                self.form.action = attr.get("action", "")
                self.form.method = attr.get("method", "post").lower()
            elif self._in_target:
                self._form_depth += 1
            return
        if not self._in_target:
            return
        if tag == "input":
            name = attr.get("name", "")
            if not name or "disabled" in attr:
                return
            kind = attr.get("type", "text").lower()
            if kind in {"submit", "button", "reset", "image", "file"}:
                return
            value = attr.get("value", "")
            if kind in {"checkbox", "radio"}:
                if "checked" in attr:
                    self.form.pairs.append((name, value))
                return
            self.form.pairs.append((name, value))
        elif tag == "textarea":
            name = attr.get("name", "")
            self._textarea_name = name or None
            self._textarea_disabled = "disabled" in attr
            self._textarea_data = []
        elif tag == "select":
            name = attr.get("name", "")
            self._select = _Select(name=name, disabled="disabled" in attr)
        elif tag == "option" and self._select is not None:
            self._select.options.append(
                _Option(
                    value=attr.get("value", ""),
                    selected="selected" in attr,
                    disabled="disabled" in attr,
                )
            )

    def handle_data(self, data: str) -> None:
        if self._in_target and self._textarea_name is not None:
            self._textarea_data.append(data)

    def handle_endtag(self, tag: str) -> None:
        if not self._in_target:
            return
        if tag == "textarea" and self._textarea_name is not None:
            if not self._textarea_disabled:
                self.form.pairs.append(
                    (self._textarea_name, "".join(self._textarea_data))
                )
            self._textarea_name = None
            self._textarea_data = []
        elif tag == "select" and self._select is not None:
            select = self._select
            self._select = None
            if not select.name or select.disabled:
                return
            chosen = next(
                (o for o in select.options if o.selected and not o.disabled),
                None,
            )
            if chosen is None:
                chosen = next((o for o in select.options if not o.disabled), None)
            if chosen is not None:
                self.form.pairs.append((select.name, chosen.value))
        elif tag == "form":
            self._form_depth -= 1
            if self._form_depth <= 0:
                self._in_target = False


def _form(html_text: str, form_id: str = "entry-form") -> _Form:
    parser = _FormParser(form_id)
    parser.feed(html_text)
    return parser.form


def _values(form: _Form, name: str) -> list[str]:
    return [value for key, value in form.pairs if key == name]


def _set(form: _Form, name: str, values: list[str] | str | None) -> None:
    if isinstance(values, str):
        values = [values]
    if values is None:
        form.pairs = [(k, v) for k, v in form.pairs if k != name]
        return
    replaced = False
    result: list[tuple[str, str]] = []
    for key, value in form.pairs:
        if key == name:
            if not replaced:
                result.extend((name, item) for item in values)
                replaced = True
            continue
        result.append((key, value))
    if not replaced:
        result.extend((name, item) for item in values)
    form.pairs = result


def _append(form: _Form, name: str, value: str) -> None:
    form.pairs.append((name, value))


def _original_token_ids(form: _Form) -> set[str]:
    """Decode the hidden original_allowed_token_ids marker (comma-joined)."""
    found: set[str] = set()
    for value in _values(form, "original_allowed_token_ids"):
        found.update(part for part in value.split(",") if part)
    return found


# ---- fixtures and owner helpers -------------------------------------------


def _make_client(tmp_path: Path, address: str = "127.0.0.1") -> tuple[TestClient, Any]:
    app = create_app(
        config=AppConfig(
            db_path=tmp_path / "vault.db",
            secure_cookies=False,
            login_per_ip_per_minute=0,
        )
    )
    return TestClient(app, client=(address, 55030)), app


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


@pytest.fixture()
def owner_site(tmp_path: Path) -> Iterator[tuple[TestClient, Any, str]]:
    client, app = _make_client(tmp_path)
    csrf = _sign_in(client)
    try:
        yield client, app, csrf
    finally:
        client.close()


def _create_other(
    app: Any,
    name: str,
    fields: list[dict[str, Any]],
    **overrides: Any,
) -> Any:
    kwargs: dict[str, Any] = {
        "name": name,
        "entry_type": "other",
        "fields": fields,
        "allowed_modes": {"hub", "fetch"},
    }
    kwargs.update(overrides)
    return app.state.hub.vault.create_entry(**kwargs)


def _other_fields() -> list[dict[str, Any]]:
    return [
        {
            "label": "alpha",
            "kind": "plain",
            "value": "plain value",
            "description": "Plain description",
        },
        {
            "label": "token_one",
            "kind": "secret",
            "value": CANARY,
            "description": "First secret description",
        },
        {
            "label": "token_two",
            "kind": "secret",
            "value": CANARY_TWO,
            "description": "Second secret description",
        },
    ]


def _browser_data(pairs: list[tuple[str, str]]) -> dict[str, list[str]]:
    """Group repeated controls the way an HTML form submission encodes them."""
    grouped: dict[str, list[str]] = {}
    for name, value in pairs:
        grouped.setdefault(name, []).append(value)
    return grouped


def _post(client: TestClient, path: str, form: _Form) -> Any:
    return client.post(path, data=_browser_data(form.pairs), follow_redirects=False)


def _form_post(client: TestClient, path: str, form: _Form) -> Any:
    return client.post(path, data=_browser_data(form.pairs), follow_redirects=False)


# ---- existing contract witnesses (must stay passing) ----------------------


def test_blank_edit_preserves_secret_field_identity_and_history(
    owner_site: tuple[TestClient, Any, str],
) -> None:
    client, app, _csrf = owner_site
    entry = _create_other(app, "Witness Blank Edit", _other_fields())
    before = app.state.hub.vault.get_entry(entry.id, reveal_secrets=True)
    ids_before = {f.label: f.id for f in before.fields}
    versions_before = {
        f.label: [(v.version, v.value) for v in f.versions]
        for f in before.fields
        if f.kind == "secret"
    }
    assert ids_before["token_one"] and ids_before["token_two"]
    assert versions_before["token_one"] == [(1, CANARY)]
    assert versions_before["token_two"] == [(1, CANARY_TWO)]

    page = client.get(f"/entries/{entry.id}/edit")
    assert page.status_code == 200
    assert CANARY not in page.text
    assert CANARY_TWO not in page.text
    form = _form(page.text)
    # Browser submits blank secret fields to mean "keep the current value".
    assert _values(form, "field__edit__token_one") == [""]
    assert _values(form, "field__edit__token_two") == [""]
    assert _values(form, "name") == ["Witness Blank Edit"]
    form.action = f"/entries/{entry.id}/edit"
    response = _post(client, f"/entries/{entry.id}/edit", form)
    assert response.status_code == 303
    assert CANARY not in response.headers.get("location", "")

    after = app.state.hub.vault.get_entry(entry.id, reveal_secrets=True)
    assert after.revision == 2
    assert {f.label: f.id for f in after.fields} == ids_before
    by_label = {f.label: f for f in after.fields}
    assert by_label["token_one"].value == CANARY
    assert by_label["token_two"].value == CANARY_TWO
    assert by_label["alpha"].value == "plain value"
    for label, kind in (("token_one", "secret"), ("token_two", "secret"), ("alpha", "plain")):
        assert by_label[label].kind == kind
    assert [(v.version, v.value) for v in by_label["token_one"].versions] == [(1, CANARY)]
    assert [(v.version, v.value) for v in by_label["token_two"].versions] == [
        (1, CANARY_TWO)
    ]
    # Stale-revision protection is unchanged.
    stale = _form(client.get(f"/entries/{entry.id}/edit").text)
    _set(stale, "expected_revision", "1")
    stale_response = _post(client, f"/entries/{entry.id}/edit", stale)
    assert stale_response.status_code == 409
    assert CANARY not in stale_response.text


def test_owner_only_reveal_requires_auth_csrf_and_fresh_reauth(tmp_path: Path) -> None:
    client, app = _make_client(tmp_path)
    try:
        csrf = _sign_in(client)
        entry = app.state.hub.vault.create_entry(
            name="Witness Reveal",
            entry_type="api_key_or_token",
            fields=[
                {"label": "service", "kind": "plain", "value": "Synthetic"},
                {"label": "base_url", "kind": "plain", "value": "https://api.example.test"},
                {"label": "token", "kind": "secret", "value": CANARY},
            ],
            allowed_modes={"hub", "fetch"},
        )
        reveal_url = f"/api/v1/entries/{entry.id}/reveal"

        anonymous = TestClient(app, client=("127.0.0.1", 55031))
        try:
            anon_page = anonymous.get(f"/entries/{entry.id}", follow_redirects=False)
            assert anon_page.status_code in {302, 303, 307}
            assert anon_page.headers["location"].startswith("/sign-in")
            assert CANARY not in anon_page.text
            anon_reveal = anonymous.post(
                reveal_url, headers={CSRF: "not-a-session"}, json={"field": "token"}
            )
            assert anon_reveal.status_code in {401, 403}
            assert CANARY not in anon_reveal.text
        finally:
            anonymous.close()

        # CSRF is required even for a signed-in owner session.
        no_csrf = client.post(reveal_url, json={"field": "token"})
        assert no_csrf.status_code in {400, 403}
        assert CANARY not in no_csrf.text
        wrong_csrf = client.post(
            reveal_url, headers={CSRF: "wrong-token"}, json={"field": "token"}
        )
        assert wrong_csrf.status_code in {400, 403}
        assert CANARY not in wrong_csrf.text

        # Stale session: reveal demands re-auth, errors never echo the value.
        state = app.state.hub
        base_time = datetime.now(UTC)
        state.sessions._clock = lambda: base_time + timedelta(seconds=400)
        try:
            stale = client.post(reveal_url, headers={CSRF: csrf}, json={"field": "token"})
            assert stale.status_code == 401
            assert stale.json()["error"]["code"] == "REAUTH_REQUIRED"
            assert CANARY not in stale.text
            bad_reauth = client.post(
                "/api/v1/auth/reauth",
                headers={CSRF: csrf},
                json={"password": "wrong synthetic password"},
            )
            assert bad_reauth.status_code in {400, 401, 403}
            assert CANARY not in bad_reauth.text
            still_stale = client.post(
                reveal_url, headers={CSRF: csrf}, json={"field": "token"}
            )
            assert still_stale.status_code == 401
            assert CANARY not in still_stale.text
            good_reauth = client.post(
                "/api/v1/auth/reauth",
                headers={CSRF: csrf},
                json={"password": PASSWORD},
            )
            assert good_reauth.status_code == 200
            fresh = client.post(reveal_url, headers={CSRF: csrf}, json={"field": "token"})
            assert fresh.status_code == 200
            assert fresh.json()["value"] == CANARY
            assert CANARY not in str(fresh.url)
        finally:
            state.sessions._clock = lambda: datetime.now(UTC)

        # Owner-only types (website login, recovery codes, secure note) stay
        # owner_only through the editor and cannot be widened to agent modes.
        for entry_type, fields in (
            (
                "website_login",
                [
                    ("url", "https://login.example.test"),
                    ("username", "owner"),
                    ("password", CANARY),
                ],
            ),
            ("recovery_codes", [("codes", CANARY)]),
            ("secure_note", [("note", CANARY)]),
        ):
            created = app.state.hub.vault.create_entry(
                name=f"Witness owner only {entry_type}",
                entry_type=entry_type,
                fields=[
                    {
                        "label": label,
                        "kind": "secret" if label in {"password", "codes", "note"} else "plain",
                        "value": value,
                    }
                    for label, value in fields
                ],
            )
            for bad_mode in ("hub", "fetch"):
                edit = _form(client.get(f"/entries/{created.id}/edit").text)
                _set(edit, "modes", [bad_mode])
                rejected = _post(client, f"/entries/{created.id}/edit", edit)
                assert rejected.status_code == 400
                assert CANARY not in rejected.text
            still = app.state.hub.vault.get_entry(created.id)
            assert still.allowed_modes == {"owner_only"}
    finally:
        client.close()


def test_restricted_grants_preserved_when_untouched(
    owner_site: tuple[TestClient, Any, str],
) -> None:
    client, app, _csrf = owner_site
    t1, _ = app.state.hub.vault.create_token("Editor token one")
    t2, _ = app.state.hub.vault.create_token("Editor token two")
    entry = _create_other(
        app,
        "Witness Restricted Grants",
        _other_fields(),
        allowed_token_ids=[t1.id],
    )
    page = client.get(f"/entries/{entry.id}/edit")
    assert page.status_code == 200
    form = _form(page.text)
    assert _values(form, "allowed_token_ids") == [t1.id]
    response = _post(client, f"/entries/{entry.id}/edit", form)
    assert response.status_code == 303
    after = app.state.hub.vault.get_entry(entry.id)
    assert after.allowed_token_ids == [t1.id]
    assert t2.id not in after.allowed_token_ids
    assert after.revision == 2


# ---- Owner form regression coverage -------------------------------------


def _duplicate_source(app: Any, token_id: str) -> Any:
    entry = _create_other(
        app,
        "Duplicate Source Entry",
        [
            {
                "label": "first, comma",
                "kind": "plain",
                "value": "plain-source-value",
                "description": "First description",
            },
            {
                "label": "second secret",
                "kind": "secret",
                "value": CANARY,
                "description": "Second description",
            },
            {
                "label": "third",
                "kind": "secret",
                "value": CANARY_TWO,
                "description": "Third description",
            },
        ],
        aliases=["source alias"],
        description="source description",
        usage_notes="source usage notes",
        environment="production",
        allowed_token_ids=[token_id],
    )
    # One prior edit gives the source version history that must not be copied.
    updated = app.state.hub.vault.update_entry(
        entry.id,
        expected_revision=1,
        fields=[
            {"label": "first, comma", "kind": "plain", "value": "plain-source-value"},
            {"label": "second secret", "kind": "secret", "value": ROTATED},
            {"label": "third", "kind": "secret", "value": CANARY_TWO},
        ],
    )
    assert updated.revision == 2
    return updated


def test_duplicate_route_renders_unsaved_schema_without_source_values(
    owner_site: tuple[TestClient, Any, str],
) -> None:
    client, app, _csrf = owner_site
    token, _ = app.state.hub.vault.create_token("Duplicate token")
    source = _duplicate_source(app, token.id)

    anon = TestClient(app, client=("127.0.0.1", 55032))
    try:
        anon_page = anon.get(f"/entries/{source.id}/duplicate", follow_redirects=False)
        assert anon_page.status_code in {302, 303, 307}
        assert anon_page.headers["location"].startswith("/sign-in")
        assert CANARY not in anon_page.text
        assert ROTATED not in anon_page.text
    finally:
        anon.close()

    response = client.get(f"/entries/{source.id}/duplicate")
    assert response.status_code == 200
    html = response.text
    for forbidden in (CANARY, ROTATED, CANARY_TWO, "plain-source-value"):
        assert forbidden not in html
    assert "source alias" not in html
    assert "source description" not in html
    assert "source usage notes" not in html
    assert "expected_revision" not in html

    form = _form(html)
    assert form.action == "/entries"
    form_values = " ".join(v for _k, v in form.pairs)
    assert source.id not in form_values
    assert "expected_revision" not in {k for k, _ in form.pairs}
    assert _values(form, "entry_type") == ["other"]
    assert _values(form, "name") == [""]
    assert _values(form, "aliases") == [""]
    assert _values(form, "description") == [""]
    assert _values(form, "usage_notes") == [""]
    # Only the entry type and custom-field schema (in order) are carried over.
    assert _values(form, "custom_label") == ["first, comma", "second secret", "third"]
    assert _values(form, "custom_kind") == ["plain", "secret", "secret"]
    assert _values(form, "custom_desc") == [
        "First description",
        "Second description",
        "Third description",
    ]
    assert _values(form, "custom_value") == ["", "", ""]
    # Clean permissions: modes preset to owner_only only, no token restriction.
    assert _values(form, "modes") == ["owner_only"]
    assert _values(form, "allowed_token_ids") == []
    assert _values(form, "environment") == [""]


def test_duplicate_draft_requires_fresh_values_and_clean_creation(
    owner_site: tuple[TestClient, Any, str],
) -> None:
    client, app, _csrf = owner_site
    token, _ = app.state.hub.vault.create_token("Duplicate create token")
    source = _duplicate_source(app, token.id)
    source_before = app.state.hub.vault.get_entry(source.id, reveal_secrets=True)

    page = client.get(f"/entries/{source.id}/duplicate")
    assert page.status_code == 200
    draft = _form(page.text)

    # Submitting the untouched draft must fail safely and create nothing.
    unchanged = _post(client, "/entries", draft)
    assert unchanged.status_code == 400
    for forbidden in (CANARY, ROTATED, CANARY_TWO):
        assert forbidden not in unchanged.text
    names = {e.name for e in app.state.hub.vault.list_entries()}
    assert names == {"Duplicate Source Entry"}

    # Fresh creation from the draft keeps only the schema, with new values.
    created_form = _form(page.text)
    _set(created_form, "name", "Duplicated Clean Entry")
    _set(
        created_form,
        "custom_value",
        ["new plain value", NEW_SECRET, "new secret two"],
    )
    response = _post(client, "/entries", created_form)
    assert response.status_code == 303
    new_id = _entry_id(response.headers["location"])
    assert new_id != source.id
    fresh = app.state.hub.vault.get_entry(new_id, reveal_secrets=True)
    assert fresh.name == "Duplicated Clean Entry"
    assert fresh.type == "other"
    assert [f.label for f in fresh.fields] == ["first, comma", "second secret", "third"]
    assert [f.kind for f in fresh.fields] == ["plain", "secret", "secret"]
    assert [f.description for f in fresh.fields] == [
        "First description",
        "Second description",
        "Third description",
    ]
    assert fresh.fields[0].value == "new plain value"
    assert fresh.fields[1].value == NEW_SECRET
    assert fresh.fields[2].value == "new secret two"
    assert [v.value for v in fresh.fields[1].versions] == [NEW_SECRET]
    assert fresh.allowed_modes == {"owner_only"}
    assert fresh.allowed_token_ids == []
    assert fresh.aliases == []
    assert fresh.description == ""
    assert fresh.usage_notes == ""
    assert fresh.environment is None

    # Source entry is untouched.
    source_after = app.state.hub.vault.get_entry(source.id, reveal_secrets=True)
    assert source_after.revision == source_before.revision
    assert source_after.allowed_token_ids == [token.id]
    assert source_after.allowed_modes == {"hub", "fetch"}
    assert {f.label: f.value for f in source_after.fields if f.kind == "secret"} == {
        "second secret": ROTATED,
        "third": CANARY_TWO,
    }

    # A typed source duplicates to an empty draft that cannot create without
    # fresh required values and never echoes the source credential.
    api_source = app.state.hub.vault.create_entry(
        name="Duplicate API Source",
        entry_type="api_key_or_token",
        fields=[
            {"label": "service", "kind": "plain", "value": "Synthetic"},
            {"label": "base_url", "kind": "plain", "value": "https://api.example.test"},
            {"label": "token", "kind": "secret", "value": CANARY},
        ],
        allowed_modes={"hub", "fetch"},
    )
    api_page = client.get(f"/entries/{api_source.id}/duplicate")
    assert api_page.status_code == 200
    assert CANARY not in api_page.text
    api_form = _form(api_page.text)
    assert _values(api_form, "field__api_key_or_token__token") == [""]
    _set(api_form, "name", "Duplicate API Blank")
    blank = _post(client, "/entries", api_form)
    assert blank.status_code == 400
    assert CANARY not in blank.text
    assert "Duplicate API Blank" not in {
        e.name for e in app.state.hub.vault.list_entries()
    }


def test_edit_field_order_json_reorders_and_preserves_comma_label_and_legacy_payload(
    owner_site: tuple[TestClient, Any, str],
) -> None:
    client, app, _csrf = owner_site
    entry = _create_other(
        app,
        "Order Comma Entry",
        [
            {"label": "zeta, prime", "kind": "secret", "value": CANARY, "description": "z"},
            {"label": "alpha", "kind": "plain", "value": "AAA", "description": "a"},
            {"label": "middle", "kind": "secret", "value": CANARY_TWO, "description": "m"},
        ],
    )
    before = app.state.hub.vault.get_entry(entry.id, reveal_secrets=True)
    ids_before = {f.label: f.id for f in before.fields}

    page = client.get(f"/entries/{entry.id}/edit")
    assert page.status_code == 200
    assert CANARY not in page.text
    form = _form(page.text)
    order_inputs = _values(form, "field_order")
    assert len(order_inputs) == 1
    # Without JavaScript the hidden order input stays empty ("no reorder");
    # the browser script fills it with the complete custom-label order.
    assert order_inputs == [""]

    _set(form, "field_order", json.dumps(["alpha", "zeta, prime", "middle"]))
    response = _post(client, f"/entries/{entry.id}/edit", form)
    assert response.status_code == 303
    after = app.state.hub.vault.get_entry(entry.id, reveal_secrets=True)
    assert after.revision == 2
    assert [f.label for f in after.fields] == ["alpha", "zeta, prime", "middle"]
    assert {f.label: f.id for f in after.fields} == ids_before
    by_label = {f.label: f for f in after.fields}
    assert by_label["alpha"].value == "AAA"
    assert by_label["zeta, prime"].value == CANARY
    assert by_label["middle"].value == CANARY_TWO
    assert [(v.version, v.value) for v in by_label["zeta, prime"].versions] == [
        (1, CANARY)
    ]
    assert [(v.version, v.value) for v in by_label["middle"].versions] == [
        (1, CANARY_TWO)
    ]

    def _positions() -> dict[str, int]:
        rows = app.state.hub.vault._require_unlocked().query(
            "SELECT label, position FROM fields WHERE entry_id = ?",
            (entry.id,),
        )
        return {row["label"]: int(row["position"]) for row in rows}

    positions_first = _positions()
    # Repeating the identical order must not move custom positions again
    # (positions are derived from declared fields only, not from last save).
    repeat = _form(client.get(f"/entries/{entry.id}/edit").text)
    _set(repeat, "field_order", json.dumps(["alpha", "zeta, prime", "middle"]))
    repeat_response = _post(client, f"/entries/{entry.id}/edit", repeat)
    assert repeat_response.status_code == 303
    repeated = app.state.hub.vault.get_entry(entry.id, reveal_secrets=True)
    assert repeated.revision == 3
    assert [f.label for f in repeated.fields] == ["alpha", "zeta, prime", "middle"]
    assert _positions() == positions_first

    # Older payloads with no field_order keep the current order and preserve a
    # label containing a comma (never split on commas).
    legacy = _form(client.get(f"/entries/{entry.id}/edit").text)
    _set(legacy, "field_order", None)
    legacy_response = _post(client, f"/entries/{entry.id}/edit", legacy)
    assert legacy_response.status_code == 303
    final = app.state.hub.vault.get_entry(entry.id, reveal_secrets=True)
    assert final.revision == 4
    assert [f.label for f in final.fields] == ["alpha", "zeta, prime", "middle"]
    assert {f.label: f.id for f in final.fields} == ids_before
    by_label = {f.label: f for f in final.fields}
    assert by_label["zeta, prime"].value == CANARY

    # An empty string field_order is also an ordinary legacy no-op.
    empty = _form(client.get(f"/entries/{entry.id}/edit").text)
    _set(empty, "field_order", "")
    empty_response = _post(client, f"/entries/{entry.id}/edit", empty)
    assert empty_response.status_code == 303
    unchanged = app.state.hub.vault.get_entry(entry.id, reveal_secrets=True)
    assert [f.label for f in unchanged.fields] == ["alpha", "zeta, prime", "middle"]


def test_edit_order_add_remove_and_invalid_inputs_roll_back(
    owner_site: tuple[TestClient, Any, str],
) -> None:
    client, app, _csrf = owner_site
    entry = _create_other(
        app,
        "Order Transaction Entry",
        [
            {"label": "keep_secret", "kind": "secret", "value": CANARY, "description": "k"},
            {"label": "remove_me", "kind": "plain", "value": "gone value", "description": "r"},
            {"label": "keep_plain", "kind": "plain", "value": "P", "description": "p"},
        ],
    )
    before = app.state.hub.vault.get_entry(entry.id, reveal_secrets=True)
    ids_before = {f.label: f.id for f in before.fields}

    form = _form(client.get(f"/entries/{entry.id}/edit").text)
    _set(form, "remove_fields", ["remove_me"])
    _append(form, "custom_label", "added")
    _append(form, "custom_kind", "secret")
    _append(form, "custom_value", NEW_SECRET)
    _append(form, "custom_desc", "added desc")
    _set(form, "field_order", json.dumps(["added", "keep_plain", "keep_secret"]))
    response = _post(client, f"/entries/{entry.id}/edit", form)
    assert response.status_code == 303
    after = app.state.hub.vault.get_entry(entry.id, reveal_secrets=True)
    assert after.revision == 2
    assert [f.label for f in after.fields] == ["added", "keep_plain", "keep_secret"]
    by_label = {f.label: f for f in after.fields}
    assert "remove_me" not in by_label
    assert by_label["keep_secret"].id == ids_before["keep_secret"]
    assert by_label["keep_secret"].value == CANARY
    assert [(v.version, v.value) for v in by_label["keep_secret"].versions] == [
        (1, CANARY)
    ]
    assert by_label["keep_plain"].id == ids_before["keep_plain"]
    assert by_label["keep_plain"].value == "P"
    assert by_label["added"].kind == "secret"
    assert by_label["added"].value == NEW_SECRET
    assert by_label["added"].description == "added desc"
    assert [(v.version, v.value) for v in by_label["added"].versions] == [
        (1, NEW_SECRET)
    ]
    snapshot = [f.label for f in after.fields]

    unknown_label = "ZZ_UNKNOWN_ORDER_LABEL"

    def _fresh_edit() -> _Form:
        fresh_form = _form(client.get(f"/entries/{entry.id}/edit").text)
        assert _values(fresh_form, "expected_revision") == ["2"]
        return fresh_form

    # Present-but-empty JSON [] is not "no ordering information" while custom
    # fields exist: it is an incomplete order and must reject.
    bad_empty_list = _fresh_edit()
    _set(bad_empty_list, "field_order", "[]")
    rejected_empty_list = _post(client, f"/entries/{entry.id}/edit", bad_empty_list)
    assert rejected_empty_list.status_code == 400
    assert CANARY not in rejected_empty_list.text
    assert 'class="alert alert-error"' in rejected_empty_list.text

    # Unknown label in field_order: rejected, generic error, not reflected.
    bad_unknown = _fresh_edit()
    _set(
        bad_unknown,
        "field_order",
        json.dumps(["added", "keep_secret", "keep_plain", unknown_label]),
    )
    rejected_unknown = _post(client, f"/entries/{entry.id}/edit", bad_unknown)
    assert rejected_unknown.status_code == 400
    assert unknown_label not in rejected_unknown.text
    assert CANARY not in rejected_unknown.text
    assert 'class="alert alert-error"' in rejected_unknown.text

    # Duplicate label in field_order: rejected with generic error.
    bad_duplicate = _fresh_edit()
    _set(bad_duplicate, "field_order", json.dumps(["added", "added", "keep_secret"]))
    rejected_duplicate = _post(client, f"/entries/{entry.id}/edit", bad_duplicate)
    assert rejected_duplicate.status_code == 400
    assert CANARY not in rejected_duplicate.text
    assert 'class="alert alert-error"' in rejected_duplicate.text

    # Incomplete order (missing a resulting label): rejected.
    bad_incomplete = _fresh_edit()
    _set(bad_incomplete, "field_order", json.dumps(["added", "keep_secret"]))
    rejected_incomplete = _post(client, f"/entries/{entry.id}/edit", bad_incomplete)
    assert rejected_incomplete.status_code == 400
    assert CANARY not in rejected_incomplete.text

    # Invalid custom kind: rejected and never stores or echoes the value.
    bad_kind = _fresh_edit()
    _append(bad_kind, "custom_label", "badkind")
    _append(bad_kind, "custom_kind", "bogus")
    _append(bad_kind, "custom_value", "BAD_KIND_VALUE")
    _append(bad_kind, "custom_desc", "bad")
    rejected_kind = _post(client, f"/entries/{entry.id}/edit", bad_kind)
    assert rejected_kind.status_code == 400
    assert "BAD_KIND_VALUE" not in rejected_kind.text
    assert CANARY not in rejected_kind.text

    # Every rejection rolled back: no partial write, revision and order intact.
    unchanged = app.state.hub.vault.get_entry(entry.id, reveal_secrets=True)
    assert unchanged.revision == 2
    assert [f.label for f in unchanged.fields] == snapshot
    assert "badkind" not in {f.label for f in unchanged.fields}
    assert {f.label: f for f in unchanged.fields}["keep_secret"].value == CANARY
    assert {f.label: f for f in unchanged.fields}["added"].value == NEW_SECRET


def test_invalid_entry_type_on_duplicate_create_is_rejected(
    owner_site: tuple[TestClient, Any, str],
) -> None:
    client, app, _csrf = owner_site
    draft = _form(client.get("/entries/new").text)
    _set(draft, "entry_type", "not_a_real_type")
    _set(draft, "name", "Bad type entry")
    response = _post(client, "/entries", draft)
    assert response.status_code == 400
    assert "Bad type entry" not in {e.name for e in app.state.hub.vault.list_entries()}


def test_untouched_restrictions_preserved_for_revoked_empty_and_mid_edit_revocation(
    owner_site: tuple[TestClient, Any, str],
) -> None:
    client, app, _csrf = owner_site
    active1, _ = app.state.hub.vault.create_token("Grant active one")
    revoked, _ = app.state.hub.vault.create_token("Grant revoked only")
    app.state.hub.vault.revoke_token(revoked.id)
    active2, _ = app.state.hub.vault.create_token("Grant active two")

    # Revoked-only restriction: the visible form has no checkbox for the
    # revoked token; an untouched submit must not widen to all active tokens.
    revoked_entry = _create_other(
        app,
        "Restricted To Revoked",
        _other_fields(),
        allowed_token_ids=[revoked.id],
    )
    page = client.get(f"/entries/{revoked_entry.id}/edit")
    assert page.status_code == 200
    assert _values(_form(page.text), "allowed_token_ids") == []
    assert _original_token_ids(_form(page.text)) == set()
    form = _form(page.text)
    response = _post(client, f"/entries/{revoked_entry.id}/edit", form)
    assert response.status_code == 303
    after_revoked = app.state.hub.vault.get_entry(revoked_entry.id)
    assert after_revoked.allowed_token_ids == [revoked.id]

    # Empty restriction (nobody allowed) stays an empty list, not "all active".
    empty_entry = _create_other(
        app,
        "Restricted To Nobody",
        _other_fields(),
        allowed_token_ids=[],
    )
    empty_page = client.get(f"/entries/{empty_entry.id}/edit")
    assert empty_page.status_code == 200
    empty_form = _form(empty_page.text)
    assert _values(empty_form, "allowed_token_ids") == []
    assert _original_token_ids(empty_form) == set()
    empty_response = _post(client, f"/entries/{empty_entry.id}/edit", empty_form)
    assert empty_response.status_code == 303
    after_empty = app.state.hub.vault.get_entry(empty_entry.id)
    assert after_empty.allowed_token_ids == []

    # Token revoked between page load and submit: the stale form's checked set
    # equals the hidden original active subset, so the stored restriction stays.
    stale_entry = _create_other(
        app,
        "Revoked Between Load And Submit",
        _other_fields(),
        allowed_token_ids=[active1.id],
    )
    loaded = client.get(f"/entries/{stale_entry.id}/edit")
    assert loaded.status_code == 200
    stale_form = _form(loaded.text)
    assert _values(stale_form, "allowed_token_ids") == [active1.id]
    assert _original_token_ids(stale_form) == {active1.id}
    app.state.hub.vault.revoke_token(active1.id)
    stale_response = _post(client, f"/entries/{stale_entry.id}/edit", stale_form)
    assert stale_response.status_code == 303
    after_stale = app.state.hub.vault.get_entry(stale_entry.id)
    assert after_stale.allowed_token_ids == [active1.id]

    # An intentional change is still applied: checking an active token changes
    # the restriction to that token.
    intentional = _form(client.get(f"/entries/{stale_entry.id}/edit").text)
    assert _original_token_ids(intentional) == set()
    _set(intentional, "allowed_token_ids", [active2.id])
    intentional_response = _post(client, f"/entries/{stale_entry.id}/edit", intentional)
    assert intentional_response.status_code == 303
    after_intentional = app.state.hub.vault.get_entry(stale_entry.id)
    assert after_intentional.allowed_token_ids == [active2.id]


def test_editor_guidance_marks_required_optional_and_keeps_usage_notes_advisory(
    owner_site: tuple[TestClient, Any, str],
) -> None:
    client, app, _csrf = owner_site
    entry = app.state.hub.vault.create_entry(
        name="Guidance Entry",
        entry_type="api_key_or_token",
        fields=[
            {
                "label": "service", "kind": "plain", "value": "Synthetic",
                "description": "Service name",
            },
            {
                "label": "base_url", "kind": "plain", "value": "https://api.example.test",
                "description": "Base URL the token may be sent to",
            },
            {
                "label": "token", "kind": "secret", "value": CANARY,
                "description": "API token or key; add one per purpose",
            },
        ],
        aliases=["guidance alias"],
        description="guidance description",
        usage_notes="advisory note for allowed agents",
        allowed_modes={"hub", "fetch"},
    )
    create_html = client.get("/entries/new").text
    edit_page = client.get(f"/entries/{entry.id}/edit")
    assert edit_page.status_code == 200
    assert CANARY not in create_html
    assert CANARY not in edit_page.text
    for html_text in (create_html, edit_page.text):
        lowered = html_text.lower()
        assert "API key or token" in html_text
        assert "Service name" in html_text
        assert "Base URL the token may be sent to" in html_text
        assert re.search(r"\brequired\b", lowered)
        assert re.search(r"\boptional\b", lowered)
        assert re.search(r"\bsecret\b", lowered)
        assert re.search(r"\bplain\b", lowered)
        # Usage notes stay advice/metadata visible to allowed agents, never a
        # permission, and mode/token controls remain separate from them.
        assert re.search(r"\badvi[cs](e|ory)\b", lowered)
        assert re.search(r"(not|never)[^<]{0,40}permission", lowered)
    # Token permissions and usage notes live in separate controls.
    edit_form = _form(edit_page.text)
    names = {k for k, _ in edit_form.pairs}
    assert "usage_notes" in names
    assert "modes" in names
    # The advisory note is rendered next to the usage-notes control, separate
    # from the allowed-use-mode checkboxes (mode controls are not in that block).
    notes_block = edit_page.text[edit_page.text.find('for="usage_notes"') - 200 :]
    notes_block = notes_block[: notes_block.find('name="modes"')]
    assert re.search(r"\badvi[cs](e|ory)\b", notes_block.lower())
    assert "name='modes'" not in notes_block and 'name="modes"' not in notes_block


def test_error_rerender_preserves_structure_and_discards_typed_secret(
    owner_site: tuple[TestClient, Any, str],
) -> None:
    client, app, _csrf = owner_site
    existing = _create_other(app, "Taken Name Entry", _other_fields())
    draft = _form(client.get("/entries/new").text)
    _set(draft, "entry_type", "other")
    _set(draft, "name", "Taken Name Entry")
    _set(draft, "modes", ["owner_only"])
    _set(draft, "custom_label", ["custom_secret", "custom_plain"])
    _set(draft, "custom_kind", ["secret", "plain"])
    _set(draft, "custom_value", ["TYPED_SECRET_MUST_NOT_REFLECT", "typed plain"])
    _set(draft, "custom_desc", ["first desc", "second desc"])
    response = _post(client, "/entries", draft)
    assert response.status_code == 400
    assert "TYPED_SECRET_MUST_NOT_REFLECT" not in response.text
    assert CANARY not in response.text
    # Structure survives the re-render; the typed values do not.
    rerendered = _form(response.text)
    assert _values(rerendered, "entry_type") == ["other"]
    assert _values(rerendered, "custom_label") == ["custom_secret", "custom_plain"]
    assert _values(rerendered, "custom_kind") == ["secret", "plain"]
    assert _values(rerendered, "custom_desc") == ["first desc", "second desc"]
    assert _values(rerendered, "custom_value") == ["", ""]
    assert {e.name for e in app.state.hub.vault.list_entries()} == {"Taken Name Entry"}
    assert app.state.hub.vault.get_entry(existing.id).revision == 1


def test_nojs_removal_and_removal_with_remaining_custom_order(
    owner_site: tuple[TestClient, Any, str],
) -> None:
    client, app, _csrf = owner_site
    entry = _create_other(
        app,
        "NoJS Removal Entry",
        [
            {"label": "keep_a", "kind": "secret", "value": CANARY, "description": "a"},
            {"label": "remove_b", "kind": "plain", "value": "B", "description": "b"},
            {"label": "keep_c", "kind": "plain", "value": "C", "description": "c"},
        ],
    )
    # Script-disabled browser: the hidden order input stays empty, so the
    # removed row does not leave a stale label list and removal still works.
    form = _form(client.get(f"/entries/{entry.id}/edit").text)
    assert _values(form, "field_order") == [""]
    _set(form, "remove_fields", ["remove_b"])
    response = _post(client, f"/entries/{entry.id}/edit", form)
    assert response.status_code == 303
    after = app.state.hub.vault.get_entry(entry.id, reveal_secrets=True)
    assert [f.label for f in after.fields] == ["keep_a", "keep_c"]
    assert {f.label: f for f in after.fields}["keep_a"].value == CANARY

    # With JavaScript semantics, removing a row drops its label from the
    # complete remaining custom order, which is then applied transactionally.
    second = _create_other(
        app,
        "Removal Reorder Entry",
        [
            {"label": "keep_a", "kind": "plain", "value": "A", "description": "a"},
            {"label": "remove_b", "kind": "plain", "value": "B", "description": "b"},
            {"label": "keep_c", "kind": "secret", "value": CANARY_TWO, "description": "c"},
        ],
    )
    form2 = _form(client.get(f"/entries/{second.id}/edit").text)
    _set(form2, "remove_fields", ["remove_b"])
    _set(form2, "field_order", json.dumps(["keep_c", "keep_a"]))
    response2 = _post(client, f"/entries/{second.id}/edit", form2)
    assert response2.status_code == 303
    after2 = app.state.hub.vault.get_entry(second.id, reveal_secrets=True)
    assert [f.label for f in after2.fields] == ["keep_c", "keep_a"]
    assert {f.label: f for f in after2.fields}["keep_c"].value == CANARY_TWO


# ---- browser fixtures -----------------------------------------------------


class _ServerThread(threading.Thread):
    def __init__(self, app: FastAPI, sock: socket.socket):
        super().__init__(daemon=True)
        self.server = uvicorn.Server(
            uvicorn.Config(app, log_level="warning", access_log=False, lifespan="off")
        )
        self.sock = sock

    def run(self) -> None:
        self.server.run(sockets=[self.sock])

    def stop(self) -> None:
        self.server.should_exit = True
        self.join(timeout=10)


@pytest.fixture()
def live_site(tmp_path: Path) -> Iterator[tuple[str, FastAPI]]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(128)
    port = sock.getsockname()[1]
    app = create_app(
        config=AppConfig(
            db_path=tmp_path / "vault.db",
            secure_cookies=False,
            login_per_ip_per_minute=0,
        )
    )
    thread = _ServerThread(app, sock)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}", app
    finally:
        thread.stop()
        sock.close()


@pytest.fixture(scope="module")
def browser() -> Iterator[Browser]:
    with sync_playwright() as playwright:
        try:
            instance = playwright.chromium.launch(headless=True)
        except Exception:
            instance = playwright.chromium.launch(
                headless=True, executable_path="/usr/bin/google-chrome"
            )
        yield instance
        instance.close()


def _new_browser_page(
    browser_instance: Browser, *, permissions: list[str] | None = None
) -> tuple[Any, Page]:
    context = browser_instance.new_context(
        viewport={"width": 1280, "height": 900}, accept_downloads=True
    )
    if permissions:
        context.grant_permissions(permissions)
    return context, context.new_page()


def _browser_sign_in(page: Page, base: str) -> None:
    page.goto(base + "/setup")
    page.fill("#password", PASSWORD)
    page.check("input[name='confirm_recovery_key_stored']")
    page.click("button[type='submit']")
    page.click("text=Continue to sign in")
    page.fill("#password", PASSWORD)
    page.click("button[type='submit']")
    page.wait_for_url("**/entries")


def _open_visible_custom_section(page: Page) -> None:
    """Open the active custom-fields disclosure when it starts collapsed."""
    disclosure = page.locator("details[data-disclosure]:visible:has(input[name='custom_label'])")
    if disclosure.count() and disclosure.first.get_attribute("open") is None:
        disclosure.first.locator("summary").first.click()


def _nav_dialogs(page: Page, link_selector: str = "a.nav-link:has-text('Entries')") -> list[str]:
    seen: list[str] = []

    def handler(dialog: Any) -> None:
        seen.append(dialog.type)
        dialog.accept()

    page.on("dialog", handler)
    try:
        page.click(link_selector)
        page.wait_for_timeout(100)
        page.wait_for_load_state("load")
        page.wait_for_url(re.compile(r"/entries$"))
    finally:
        page.remove_listener("dialog", handler)
    return seen


def test_browser_friendly_badges_guidance_and_owner_only_edit_limits(
    live_site: tuple[str, FastAPI], browser: Browser
) -> None:
    base, app = live_site
    context, page = _new_browser_page(browser)
    try:
        _browser_sign_in(page, base)
        sudo = app.state.hub.vault.create_entry(
            name="Browser Sudo Badges",
            entry_type="sudo_linux_admin",
            fields=[
                {"label": "machine", "kind": "plain", "value": "synthetic-host"},
                {"label": "account", "kind": "plain", "value": "deploy"},
                {"label": "password", "kind": "secret", "value": CANARY},
                {"label": "ip_address", "kind": "plain", "value": "192.0.2.10"},
            ],
            usage_notes="advisory note only",
            allowed_modes={"hub"},
        )
        page.goto(base + "/entries/new")
        page.select_option("#entry_type", "sudo_linux_admin")
        section = page.locator(".type-section[data-type='sudo_linux_admin']")
        expect(section.locator(".badge-required")).to_have_count(3)
        expect(section.locator(".badge-optional")).to_have_count(1)
        assert section.locator(".badge-kind-secret").count() >= 1
        assert section.locator(".badge-kind-plain").count() >= 1

        page.goto(f"{base}/entries/{sudo.id}/edit")
        page.wait_for_load_state("load")
        # Friendly display name is shown while JS keeps the canonical type for
        # guidance and owner-only limits.
        expect(page.locator("#entry_type")).to_have_value("Sudo / Linux admin")
        expect(page.locator("#type-guidance")).to_contain_text("passwordless sudo")
        assert page.locator(".badge-required").count() >= 2
        assert page.locator(".badge-optional").count() >= 1
        assert page.locator(".badge-kind-secret").count() >= 1
        assert page.locator(".badge-kind-plain").count() >= 1
        # Usage-notes hint stays advisory.
        usage_hint = page.locator("#usage_notes").locator(
            "xpath=ancestor::div[contains(@class,'field')][1]"
        )
        if page.locator("#disc-entry-details").get_attribute("open") is None:
            page.locator("#disc-entry-details summary").click()
        hint_text = usage_hint.inner_text().lower()
        assert re.search(r"\badvi[cs](e|ory)\b", hint_text)
        assert re.search(r"(not|never)[^.]{0,60}permission", hint_text)

        page.goto(f"{base}/entries/{sudo.id}")
        page.wait_for_load_state("load")
        assert page.locator(".field-block .badge-required").count() >= 1
        assert page.locator(".field-block .badge-optional").count() >= 1
        assert page.locator(".field-block .badge-kind-secret").count() >= 1
        assert page.locator(".field-block .badge-kind-plain").count() >= 1
        assert CANARY not in page.content()

        # Owner-only type on the edit form: JS hides/disables hub and fetch so
        # a friendly display value cannot accidentally drop the hard limits.
        owner_only = app.state.hub.vault.create_entry(
            name="Browser Owner Only",
            entry_type="website_login",
            fields=[
                {"label": "url", "kind": "plain", "value": "https://login.example.test"},
                {"label": "username", "kind": "plain", "value": "owner"},
                {"label": "password", "kind": "secret", "value": CANARY},
            ],
        )
        page.goto(f"{base}/entries/{owner_only.id}/edit")
        page.wait_for_load_state("load")
        expect(page.locator("#entry_type")).to_have_value("Website login")
        expect(page.locator("input[name='modes'][value='owner_only']")).to_be_checked()
        expect(page.locator("input[name='modes'][value='owner_only']")).to_be_visible()
        expect(page.locator("input[name='modes'][value='hub']")).to_be_hidden()
        expect(page.locator("input[name='modes'][value='fetch']")).to_be_hidden()
        expect(page.locator("#disc-entry-access")).to_be_hidden()
        assert CANARY not in page.content()
    finally:
        context.close()


def test_browser_duplicate_structure_draft_and_clean_creation(
    live_site: tuple[str, FastAPI], browser: Browser
) -> None:
    base, app = live_site
    context, page = _new_browser_page(browser)
    try:
        _browser_sign_in(page, base)
        token, _ = app.state.hub.vault.create_token("Browser dup token")
        source = _duplicate_source(app, token.id)
        page.goto(f"{base}/entries/{source.id}")
        page.wait_for_load_state("load")
        for secret_value in (CANARY, ROTATED, CANARY_TWO):
            assert secret_value not in page.content()
        page.click("a:has-text('Duplicate structure')")
        page.wait_for_url(re.compile(rf"/entries/{source.id}/duplicate$"))
        page.wait_for_load_state("load")
        html = page.content()
        for forbidden in (CANARY, ROTATED, CANARY_TWO, "plain-source-value", "source alias"):
            assert forbidden not in html
        expect(page.locator("#entry_type")).to_have_value("other")
        expect(page.locator("#name")).to_have_value("")
        labels = page.locator("input[name='custom_label']")
        assert labels.evaluate_all("els => els.map(e => e.value)") == [
            "first, comma",
            "second secret",
            "third",
        ]
        kinds = page.locator("select[name='custom_kind']")
        assert kinds.evaluate_all("els => els.map(e => e.value)") == [
            "plain",
            "secret",
            "secret",
        ]
        descs = page.locator("input[name='custom_desc']")
        assert descs.evaluate_all("els => els.map(e => e.value)") == [
            "First description",
            "Second description",
            "Third description",
        ]
        values = page.locator("textarea[name='custom_value']")
        assert values.evaluate_all("els => els.map(e => e.value)") == ["", "", ""]
        expect(page.locator("input[name='modes'][value='owner_only']")).to_be_checked()
        expect(page.locator("input[name='modes'][value='hub']")).not_to_be_checked()
        expect(page.locator("input[name='modes'][value='fetch']")).not_to_be_checked()
        assert page.locator("input[name='allowed_token_ids']:checked").count() == 0
        # Banner names the source as context only; no source identity is in a control.
        if page.locator(".alert-info").count():
            expect(page.locator(".alert-info")).to_contain_text("Duplicate Source Entry")
        assert page.locator("input[name='expected_revision']").count() == 0

        page.fill("#name", "Browser Dup Child")
        _open_visible_custom_section(page)
        values.nth(0).fill("CHILD_PLAIN_VALUE")
        values.nth(1).fill(NEW_SECRET)
        values.nth(2).fill("CHILD_SECOND_SECRET")
        page.click("#entry-form button[type='submit']")
        page.wait_for_url(re.compile(r"/entries/[0-9a-f-]{8,}(\?.*)?$"))
        child_id = page.url.split("?")[0].rstrip("/").split("/")[-1]
        assert child_id != source.id
        fresh = app.state.hub.vault.get_entry(child_id, reveal_secrets=True)
        assert fresh.name == "Browser Dup Child"
        assert [f.label for f in fresh.fields] == ["first, comma", "second secret", "third"]
        assert [f.kind for f in fresh.fields] == ["plain", "secret", "secret"]
        assert [f.value for f in fresh.fields] == [
            "CHILD_PLAIN_VALUE",
            NEW_SECRET,
            "CHILD_SECOND_SECRET",
        ]
        assert fresh.allowed_modes == {"owner_only"}
        assert fresh.allowed_token_ids == []
        assert fresh.aliases == []
        assert fresh.description == ""
        assert fresh.usage_notes == ""
        assert fresh.environment is None
        # Source remains untouched.
        unchanged = app.state.hub.vault.get_entry(source.id, reveal_secrets=True)
        assert unchanged.revision == 2
        assert unchanged.allowed_modes == {"hub", "fetch"}
        assert unchanged.allowed_token_ids == [token.id]
        assert {f.label: f.value for f in unchanged.fields if f.kind == "secret"} == {
            "second secret": ROTATED,
            "third": CANARY_TWO,
        }

        # A catalog-type source with legacy extra fields duplicates its typed
        # schema plus the extra custom rows into the ordinary create form.
        typed_source = app.state.hub.vault.create_entry(
            name="Browser Typed Legacy Source",
            entry_type="api_key_or_token",
            fields=[
                {"label": "service", "kind": "plain", "value": "Typed Source Service"},
                {"label": "base_url", "kind": "plain", "value": "https://typed.example.test"},
                {"label": "token", "kind": "secret", "value": CANARY},
                {
                    "label": "legacy_extra",
                    "kind": "secret",
                    "value": CANARY_TWO,
                    "description": "Legacy extra description",
                },
            ],
            allowed_modes={"hub", "fetch"},
            allowed_token_ids=[token.id],
        )
        page.goto(f"{base}/entries/{typed_source.id}")
        page.wait_for_load_state("load")
        page.click("a:has-text('Duplicate structure')")
        page.wait_for_url(re.compile(rf"/entries/{typed_source.id}/duplicate$"))
        page.wait_for_load_state("load")
        typed_html = page.content()
        for forbidden in (CANARY, CANARY_TWO, "Typed Source Service", "https://typed.example.test"):
            assert forbidden not in typed_html
        expect(page.locator("#entry_type")).to_have_value("api_key_or_token")
        # Form controls must not carry source identity or identity markers.
        assert page.locator("input[name='draft_source_id']").count() == 0
        input_values = page.evaluate(
            "() => Array.from(document.querySelectorAll('input')).map(el => el.value)"
        )
        assert typed_source.id not in input_values
        # Unique element IDs: the typed legacy region must not duplicate the
        # hidden Other section's disclosure/custom-field IDs.
        element_ids = page.evaluate(
            "() => Array.from(document.querySelectorAll('[id]')).map(el => el.id)"
        )
        duplicates = sorted({i for i in element_ids if element_ids.count(i) > 1})
        assert duplicates == []
        _open_visible_custom_section(page)
        assert page.locator("input[name='custom_label']:visible").evaluate_all(
            "els => els.map(e => e.value)"
        ) == ["legacy_extra"]
        assert page.locator("select[name='custom_kind']:visible").evaluate_all(
            "els => els.map(e => e.value)"
        ) == ["secret"]
        assert page.locator("input[name='custom_desc']:visible").evaluate_all(
            "els => els.map(e => e.value)"
        ) == ["Legacy extra description"]
        assert page.locator("textarea[name='custom_value']:visible").evaluate_all(
            "els => els.map(e => e.value)"
        ) == [""]
        # The add-custom-row control still works alongside the carried schema.
        page.locator("button[data-add-custom-row]:visible").click()
        expect(page.locator("input[name='custom_label']:visible")).to_have_count(2)
        assert page.locator("input[name='custom_label']:visible").nth(1).input_value() == ""
        expect(page.locator("input[name='modes'][value='owner_only']")).to_be_checked()
        assert page.locator("input[name='allowed_token_ids']:checked").count() == 0
        page.fill("#name", "Browser Typed Legacy Child")
        page.fill("[name='field__api_key_or_token__service']", "Fresh Typed Service")
        page.fill("[name='field__api_key_or_token__base_url']", "https://fresh-typed.example.test")
        page.fill("[name='field__api_key_or_token__token']", NEW_SECRET)
        page.locator("textarea[name='custom_value']:visible").first.fill(
            "BROWSER_LEGACY_SECRET"
        )
        page.click("#entry-form button[type='submit']")
        page.wait_for_url(re.compile(r"/entries/[0-9a-f-]{8,}(\?.*)?$"))
        typed_child_id = page.url.split("?")[0].rstrip("/").split("/")[-1]
        assert typed_child_id != typed_source.id
        typed_child = app.state.hub.vault.get_entry(typed_child_id, reveal_secrets=True)
        typed_by_label = {f.label: f for f in typed_child.fields}
        assert typed_by_label["service"].value == "Fresh Typed Service"
        assert typed_by_label["token"].value == NEW_SECRET
        assert typed_by_label["legacy_extra"].kind == "secret"
        assert typed_by_label["legacy_extra"].value == "BROWSER_LEGACY_SECRET"
        assert typed_by_label["legacy_extra"].description == "Legacy extra description"
        assert typed_child.allowed_modes == {"owner_only"}
        assert typed_child.allowed_token_ids == []
        assert typed_child.aliases == []
        assert typed_child.environment is None
        typed_source_after = app.state.hub.vault.get_entry(
            typed_source.id, reveal_secrets=True
        )
        assert typed_source_after.revision == 1
        assert {f.label: f.value for f in typed_source_after.fields}["token"] == CANARY
    finally:
        context.close()


def test_browser_keyboard_reorder_retains_secrets_and_history(
    live_site: tuple[str, FastAPI], browser: Browser
) -> None:
    base, app = live_site
    context, page = _new_browser_page(browser)
    try:
        _browser_sign_in(page, base)
        entry = _create_other(
            app,
            "Browser Reorder Entry",
            [
                {"label": "first_secret", "kind": "secret", "value": CANARY, "description": "one"},
                {"label": "second_plain", "kind": "plain", "value": "P2", "description": "two"},
                {
                    "label": "third_secret", "kind": "secret", "value": CANARY_TWO,
                    "description": "three",
                },
            ],
        )
        before = app.state.hub.vault.get_entry(entry.id, reveal_secrets=True)
        ids_before = {f.label: f.id for f in before.fields}

        page.goto(f"{base}/entries/{entry.id}/edit")
        page.wait_for_load_state("load")
        assert CANARY not in page.content()
        rows = page.locator("#entry-form [data-move-row][data-custom-label]")
        assert rows.evaluate_all("rs => rs.map(r => r.getAttribute('data-custom-label'))") == [
            "first_secret",
            "second_plain",
            "third_secret",
        ]
        order = page.locator("#field-order")
        # Order is sent only after an actual Move; untouched forms stay no-op.
        assert order.input_value() == ""

        # Keyboard: focus Move down on the first row and press Enter.
        rows.first.locator("[data-move-field='down']").focus()
        page.keyboard.press("Enter")
        assert rows.evaluate_all("rs => rs.map(r => r.getAttribute('data-custom-label'))") == [
            "second_plain",
            "first_secret",
            "third_secret",
        ]
        assert json.loads(order.input_value()) == [
            "second_plain",
            "first_secret",
            "third_secret",
        ]
        # Keyboard focus stays on the moved row's Move control.
        assert page.evaluate(
            "() => { const el = document.activeElement;"
            " const row = el && el.closest('[data-move-row]');"
            " return [el ? el.getAttribute('data-move-field') : null,"
            " row ? row.getAttribute('data-custom-label') : null]; }"
        ) == ["down", "first_secret"]
        # Move the last row up with the button too.
        rows.nth(2).locator("[data-move-field='up']").click()
        assert rows.evaluate_all("rs => rs.map(r => r.getAttribute('data-custom-label'))") == [
            "second_plain",
            "third_secret",
            "first_secret",
        ]
        assert json.loads(order.input_value()) == [
            "second_plain",
            "third_secret",
            "first_secret",
        ]
        page.click("#entry-form button[type='submit']")
        page.wait_for_url(re.compile(r"/entries/[0-9a-f-]{8,}(\?.*)?$"))
        after = app.state.hub.vault.get_entry(entry.id, reveal_secrets=True)
        assert [f.label for f in after.fields] == [
            "second_plain",
            "third_secret",
            "first_secret",
        ]
        assert {f.label: f.id for f in after.fields} == ids_before
        by_label = {f.label: f for f in after.fields}
        assert by_label["first_secret"].value == CANARY
        assert by_label["third_secret"].value == CANARY_TWO
        assert by_label["second_plain"].value == "P2"
        assert [(v.version, v.value) for v in by_label["first_secret"].versions] == [
            (1, CANARY)
        ]
        assert [(v.version, v.value) for v in by_label["third_secret"].versions] == [
            (1, CANARY_TWO)
        ]

        page.goto(f"{base}/entries/{entry.id}/edit")
        page.wait_for_load_state("load")
        assert page.locator("#entry-form [data-move-row][data-custom-label]").evaluate_all(
            "rs => rs.map(r => r.getAttribute('data-custom-label'))"
        ) == ["second_plain", "third_secret", "first_secret"]
        assert page.locator("[name='field__edit__first_secret']").input_value() == ""
        assert CANARY not in page.content()

        # Version history still loads for a retained field.
        page.goto(f"{base}/entries/{entry.id}")
        page.wait_for_load_state("load")
        assert CANARY not in page.content()
        page.locator("[data-versions-field='first_secret']").click()
        expect(page.locator(".versions-panel[data-versions-for='first_secret']")).to_contain_text(
            "Version 1"
        )
        page.locator("[data-reveal-field='first_secret']").click()
        expect(page.locator("[data-secret-output='first_secret']")).to_have_text(CANARY)
    finally:
        context.close()


def test_browser_generator_local_only_dirty_and_storage_hygiene(
    live_site: tuple[str, FastAPI], browser: Browser
) -> None:
    base, app = live_site
    context, page = _new_browser_page(browser)
    writes: list[list[str]] = []
    requests: list[str] = []
    console_logs: list[str] = []
    marker = "__EDITOR_STORAGE_WRITE__"
    try:
        def on_console(msg: Any) -> None:
            if msg.text.startswith(marker):
                writes.append(json.loads(msg.text[len(marker):]))
            else:
                console_logs.append(msg.text)

        page.on("console", on_console)
        page.on("request", lambda req: requests.append(req.url))
        page.add_init_script(
            f"""
            ((marker) => {{
              const proto = Storage.prototype;
              const setItem = proto.setItem;
              const removeItem = proto.removeItem;
              proto.setItem = function (key, value) {{
                console.log(marker + JSON.stringify(["set", String(key), String(value)]));
                return setItem.apply(this, arguments);
              }};
              proto.removeItem = function (key) {{
                console.log(marker + JSON.stringify(["remove", String(key)]));
                return removeItem.apply(this, arguments);
              }};
            }})({json.dumps(marker)});
            """
        )
        _browser_sign_in(page, base)

        page.goto(base + "/entries/new")
        page.wait_for_load_state("load")
        # Generator availability follows the catalog flag.
        assert page.locator("[data-generate-target='#fld-website_login-password']").count() == 1
        assert page.locator("[data-generate-target='#fld-api_key_or_token-token']").count() == 1
        assert page.locator("[data-generate-target='#fld-database-password']").count() == 1
        assert page.locator("[data-generate-target='#fld-sudo_linux_admin-password']").count() == 1
        for forbidden in ("private_key", "file", "codes", "note"):
            target = {
                "private_key": "#fld-ssh_access-private_key",
                "file": "#fld-file_credential-file",
                "codes": "#fld-recovery_codes-codes",
                "note": "#fld-secure_note-note",
            }[forbidden]
            assert page.locator(f"[data-generate-target='{target}']").count() == 0

        page.select_option("#entry_type", "website_login")
        gen = page.locator("[data-generate-target='#fld-website_login-password']")
        expect(gen).to_be_visible()
        requests.clear()
        gen.click()
        first = page.locator("#fld-website_login-password").input_value()
        assert len(first) >= 16 and not any(ch.isspace() for ch in first)
        page.wait_for_timeout(150)
        assert requests == []
        gen.click()
        second = page.locator("#fld-website_login-password").input_value()
        assert second and second != first
        # Generated value never enters DOM attributes, storage, URLs or logs.
        attrs = page.evaluate(
            "() => Array.from(document.querySelectorAll('*')).map(el => "
            "Array.from(el.attributes).map(a => a.value).join(' ')).join(' ')"
        )
        for generated in (first, second):
            assert generated not in attrs
            assert generated not in page.content()
            assert generated not in page.url
            assert generated not in "\n".join(console_logs)
        stored = page.evaluate(
            "() => JSON.stringify([Object.assign({}, localStorage), "
            "Object.assign({}, sessionStorage)])"
        )
        cookie_values = "\n".join(str(c.get("value", "")) for c in context.cookies())
        for generated in (first, second):
            assert generated not in (stored or "")
            assert generated not in cookie_values

        # Generation marks the form dirty: leaving raises a beforeunload dialog.
        dialogs = _nav_dialogs(page)
        assert "beforeunload" in dialogs

        # Custom rows have a generator that follows the kind control.
        page.goto(base + "/entries/new")
        page.wait_for_load_state("load")
        page.select_option("#entry_type", "other")
        custom_section = page.locator("#disc-entry-custom")
        if custom_section.get_attribute("open") is None:
            custom_section.locator("summary").click()
        row = page.locator(".custom-row").first
        row.locator("select[name='custom_kind']").select_option("plain")
        expect(row.locator("[data-generate-row]")).to_be_disabled()
        row.locator("select[name='custom_kind']").select_option("secret")
        expect(row.locator("[data-generate-row]")).to_be_enabled()
        row.locator("[data-generate-row]").click()
        custom_value = row.locator("textarea[name='custom_value']").input_value()
        assert len(custom_value) >= 16 and not any(ch.isspace() for ch in custom_value)
        assert custom_value not in page.content()

        # Only the disclosure presentation key may be written, with allowlisted
        # boolean values; no editor draft or generated value is persisted.
        written_keys = {op[1] for op in writes}
        assert written_keys <= {"gph-disclosures"}, written_keys
        current = page.evaluate("() => Object.assign({}, localStorage)")
        assert set(current) <= {"gph-disclosures"}
        if "gph-disclosures" in current:
            parsed = json.loads(current["gph-disclosures"])
            assert set(parsed) <= ALLOWED_DISCLOSURE_IDS
            assert all(isinstance(v, bool) for v in parsed.values())
        assert page.evaluate("() => sessionStorage.length") == 0
        assert custom_value not in json.dumps(current)
        assert first not in json.dumps(current)
        page.reload()
        page.wait_for_load_state("load")
        assert page.locator("#name").input_value() == ""
        assert page.locator("textarea[name='custom_value']").first.input_value() == ""
    finally:
        context.close()


def test_browser_reveal_hide_copy_reauth_and_no_secret_leaks(
    live_site: tuple[str, FastAPI], browser: Browser
) -> None:
    base, app = live_site
    context, page = _new_browser_page(
        browser, permissions=["clipboard-read", "clipboard-write"]
    )
    console_logs: list[str] = []
    try:
        page.on("console", lambda msg: console_logs.append(msg.text))
        _browser_sign_in(page, base)
        entry = app.state.hub.vault.create_entry(
            name="Browser Reveal Entry",
            entry_type="api_key_or_token",
            fields=[
                {"label": "service", "kind": "plain", "value": "Synthetic"},
                {"label": "base_url", "kind": "plain", "value": "https://api.example.test"},
                {"label": "token", "kind": "secret", "value": CANARY},
            ],
            allowed_modes={"hub", "fetch"},
        )
        page.goto(f"{base}/entries/{entry.id}")
        page.wait_for_load_state("load")
        row = page.locator(".value-row:has([data-secret-output])").first
        output = page.locator("[data-secret-output='token']")
        reveal = row.locator("[data-reveal-entry]")
        copy_btn = row.locator("[data-copy-target]")
        hide_btn = row.locator("[data-hide-secret]")
        assert CANARY not in page.content()
        expect(output).to_have_text("****")
        expect(copy_btn).to_be_disabled()
        expect(hide_btn).to_be_disabled()

        reveal.click()
        expect(output).to_have_text(CANARY)
        expect(copy_btn).to_be_enabled()
        expect(hide_btn).to_be_enabled()
        copy_btn.click()
        assert page.evaluate("() => navigator.clipboard.readText()") == CANARY
        # Copy failure is reported without echoing the value anywhere.
        page.evaluate(
            """() => {
              try {
                navigator.clipboard.writeText = () => Promise.reject(new Error('synthetic denied'));
              } catch (err) {}
              document.execCommand = () => false;
            }"""
        )
        copy_btn.click()
        page.wait_for_timeout(150)
        message = page.locator("body").inner_text().lower()
        assert re.search(r"copy (failed|was not possible)", message)
        assert CANARY not in "\n".join(console_logs)

        hide_btn.click()
        expect(output).to_have_text("****")
        expect(copy_btn).to_be_disabled()
        expect(hide_btn).to_be_disabled()
        assert CANARY not in page.content()
        assert CANARY not in page.evaluate("() => document.body.innerHTML")

        # Stale authenticated session requires re-auth in the dialog; a wrong
        # password reports an error without revealing the secret.
        state = app.state.hub
        base_time = datetime.now(UTC)
        state.sessions._clock = lambda: base_time + timedelta(seconds=400)
        try:
            reveal.click()
            expect(page.locator("#reauth-dialog")).to_be_visible()
            page.fill("#reauth-password", "wrong synthetic password")
            page.click("#reauth-submit")
            expect(page.locator("#reauth-error")).not_to_have_text("")
            assert CANARY not in page.locator("#reauth-error").inner_text()
            expect(page.locator("#reauth-dialog")).to_be_visible()
            # The pending reveal never displays the value while re-auth fails.
            expect(output).not_to_have_text(CANARY)
            expect(copy_btn).to_be_disabled()
            page.fill("#reauth-password", PASSWORD)
            page.click("#reauth-submit")
            expect(output).to_have_text(CANARY)
            hide_btn.click()
            expect(output).to_have_text("****")
        finally:
            state.sessions._clock = lambda: datetime.now(UTC)

        stored = page.evaluate(
            "() => JSON.stringify([Object.assign({}, localStorage), "
            "Object.assign({}, sessionStorage)])"
        )
        attrs = page.evaluate(
            "() => Array.from(document.querySelectorAll('*')).map(el => "
            "Array.from(el.attributes).map(a => a.value).join(' ')).join(' ')"
        )
        assert CANARY not in (stored or "")
        assert CANARY not in attrs
        assert CANARY not in page.url
        assert CANARY not in "\n".join(console_logs)
    finally:
        context.close()


def test_browser_reveal_timeout_pagehide_and_stale_response_do_not_repopulate(
    live_site: tuple[str, FastAPI], browser: Browser
) -> None:
    base, app = live_site
    context, page = _new_browser_page(browser)
    try:
        _browser_sign_in(page, base)
        entry = app.state.hub.vault.create_entry(
            name="Browser Conceal Entry",
            entry_type="api_key_or_token",
            fields=[
                {"label": "service", "kind": "plain", "value": "Synthetic"},
                {"label": "base_url", "kind": "plain", "value": "https://api.example.test"},
                {"label": "token", "kind": "secret", "value": CANARY},
            ],
            allowed_modes={"hub", "fetch"},
        )
        page.goto(f"{base}/entries/{entry.id}")
        page.wait_for_load_state("load")
        row = page.locator(".value-row:has([data-secret-output])").first
        output = page.locator("[data-secret-output='token']")
        reveal = row.locator("[data-reveal-entry]")
        copy_btn = row.locator("[data-copy-target]")
        hide_btn = row.locator("[data-hide-secret]")

        # 120-second automatic conceal: fast-forward Playwright's fake clock.
        page.clock.install()
        reveal.click()
        expect(output).to_have_text(CANARY)
        expect(copy_btn).to_be_enabled()
        page.clock.fast_forward(121_000)
        expect(output).to_have_text("****")
        expect(copy_btn).to_be_disabled()
        expect(hide_btn).to_be_disabled()

        # pagehide clears the DOM immediately.
        reveal.click()
        expect(output).to_have_text(CANARY)
        page.evaluate(
            "() => { window.dispatchEvent(new PageTransitionEvent('pagehide')); "
            "document.dispatchEvent(new PageTransitionEvent('pagehide')); }"
        )
        expect(output).to_have_text("****")
        expect(copy_btn).to_be_disabled()

        # A delayed reveal response must not repopulate after Hide or pagehide.
        held: list[Route] = []

        def hold(route: Route) -> None:
            held.append(route)

        page.route("**/api/v1/entries/*/reveal", hold)
        try:
            reveal.click()
            for _ in range(100):
                if held:
                    break
                page.wait_for_timeout(20)
            assert held, "reveal request was not issued"
            expect(hide_btn).to_be_enabled()
            hide_btn.click()
            expect(output).to_have_text("****")
            held.pop(0).fulfill(
                status=200,
                headers={"Content-Type": "application/json"},
                body=json.dumps(
                    {
                        "entry_id": entry.id,
                        "field": "token",
                        "kind": "secret",
                        "value": CANARY,
                        "value_encoding": "utf-8",
                    }
                ),
            )
            page.wait_for_timeout(150)
            expect(output).to_have_text("****")
            expect(copy_btn).to_be_disabled()

            reveal.click()
            for _ in range(100):
                if held:
                    break
                page.wait_for_timeout(20)
            assert held, "reveal request was not issued after pagehide path"
            page.evaluate(
                "() => { window.dispatchEvent(new PageTransitionEvent('pagehide')); "
                "document.dispatchEvent(new PageTransitionEvent('pagehide')); }"
            )
            expect(output).to_have_text("****")
            held.pop(0).fulfill(
                status=200,
                headers={"Content-Type": "application/json"},
                body=json.dumps(
                    {
                        "entry_id": entry.id,
                        "field": "token",
                        "kind": "secret",
                        "value": CANARY,
                        "value_encoding": "utf-8",
                    }
                ),
            )
            page.wait_for_timeout(150)
            expect(output).to_have_text("****")
            expect(copy_btn).to_be_disabled()
        finally:
            page.unroute("**/api/v1/entries/*/reveal", hold)
        assert CANARY not in page.content()
    finally:
        context.close()


def test_browser_dirty_warning_validation_save_and_reload_reset(
    live_site: tuple[str, FastAPI], browser: Browser
) -> None:
    base, _app = live_site
    context, page = _new_browser_page(browser)
    try:
        _browser_sign_in(page, base)

        # Unmodified form leaves without a dialog.
        page.goto(base + "/entries/new")
        page.wait_for_load_state("load")
        assert _nav_dialogs(page) == []
        page.wait_for_url(re.compile(r"/entries$"))

        # Dirty form raises the native warning.
        page.goto(base + "/entries/new")
        page.wait_for_load_state("load")
        page.fill("#name", "Dirty Navigation")
        assert "beforeunload" in _nav_dialogs(page)

        # Canceled submission via native validation keeps the form dirty.
        page.goto(base + "/entries/new")
        page.wait_for_load_state("load")
        page.fill("#name", "Dirty Validation")
        page.click("#entry-form button[type='submit']")
        page.wait_for_load_state("load")
        assert page.url.endswith("/entries/new")
        assert "beforeunload" in _nav_dialogs(page)

        # Successful submit clears dirty: no dialog during save or after.
        page.goto(base + "/entries/new")
        page.wait_for_load_state("load")
        page.select_option("#entry_type", "api_key_or_token")
        page.fill("[name='field__api_key_or_token__service']", "Synthetic")
        page.fill("[name='field__api_key_or_token__base_url']", "https://api.example.test")
        page.fill("[name='field__api_key_or_token__token']", CANARY)
        page.fill("#name", "Dirty Save Clears")
        save_dialogs = _nav_dialogs_for_submit(page)
        assert save_dialogs == []
        page.wait_for_url(re.compile(r"/entries/[0-9a-f-]{8,}(\?.*)?$"))
        expect(page.locator("h1")).to_contain_text("Dirty Save Clears")
        assert _nav_dialogs(page) == []

        # Reload discards typed drafts and resets the clean state.
        page.goto(base + "/entries/new")
        page.wait_for_load_state("load")
        page.fill("#name", "Draft Not Persisted")
        page.reload()
        page.wait_for_load_state("load")
        assert page.locator("#name").input_value() == ""
        assert _nav_dialogs(page) == []
    finally:
        context.close()


def _nav_dialogs_for_submit(page: Page) -> list[str]:
    """Click the form submit and record any dialog that blocks navigation."""
    seen: list[str] = []

    def handler(dialog: Any) -> None:
        seen.append(dialog.type)
        dialog.accept()

    page.on("dialog", handler)
    try:
        page.click("#entry-form button[type='submit']")
        page.wait_for_url(re.compile(r"/entries/[0-9a-f-]{8,}(\?.*)?$"))
    finally:
        page.remove_listener("dialog", handler)
    return seen


def test_duplicate_typed_entry_carries_legacy_extra_schema(
    owner_site: tuple[TestClient, Any, str],
) -> None:
    client, app, _csrf = owner_site
    token, _ = app.state.hub.vault.create_token("Typed legacy token")
    source = app.state.hub.vault.create_entry(
        name="Typed Legacy Source",
        entry_type="api_key_or_token",
        fields=[
            {"label": "service", "kind": "plain", "value": "Legacy Service"},
            {"label": "base_url", "kind": "plain", "value": "https://legacy.example.test"},
            {"label": "token", "kind": "secret", "value": CANARY},
            {
                "label": "legacy_extra",
                "kind": "secret",
                "value": CANARY_TWO,
                "description": "Legacy extra description",
            },
            {
                "label": "legacy_plain, tag",
                "kind": "plain",
                "value": "SOURCE_TAG_VALUE",
                "description": "Legacy plain description",
            },
        ],
        aliases=["typed source alias"],
        description="typed source description",
        usage_notes="typed source notes",
        environment="production",
        allowed_modes={"hub", "fetch"},
        allowed_token_ids=[token.id],
    )
    page = client.get(f"/entries/{source.id}/duplicate")
    assert page.status_code == 200
    html = page.text
    for forbidden in (
        CANARY,
        CANARY_TWO,
        "SOURCE_TAG_VALUE",
        "Legacy Service",
        "https://legacy.example.test",
        "typed source alias",
        "typed source description",
        "typed source notes",
    ):
        assert forbidden not in html
    form = _form(html)
    assert form.action == "/entries"
    names = {k for k, _ in form.pairs}
    form_values = " ".join(v for _k, v in form.pairs)
    assert source.id not in form_values
    assert "draft_source_id" not in names
    assert token.id not in _values(form, "allowed_token_ids")
    assert _values(form, "entry_type") == ["api_key_or_token"]
    assert _values(form, "name") == [""]
    for typed_field in ("service", "base_url", "token"):
        assert _values(form, f"field__api_key_or_token__{typed_field}") == [""]
    labels = _values(form, "custom_label")
    kinds = _values(form, "custom_kind")
    descs = _values(form, "custom_desc")
    values = _values(form, "custom_value")
    custom_rows = [
        (
            label,
            kinds[i] if i < len(kinds) else "",
            descs[i] if i < len(descs) else "",
            values[i] if i < len(values) else "",
        )
        for i, label in enumerate(labels)
        if label.strip()
    ]
    assert custom_rows == [
        ("legacy_extra", "secret", "Legacy extra description", ""),
        ("legacy_plain, tag", "plain", "Legacy plain description", ""),
    ]
    assert _values(form, "modes") == ["owner_only"]
    assert _values(form, "environment") == [""]

    def _clean_draft() -> _Form:
        draft_form = _form(html)
        for custom_name in ("custom_label", "custom_kind", "custom_value", "custom_desc"):
            _set(draft_form, custom_name, None)
        _set(draft_form, "custom_label", ["legacy_extra", "legacy_plain, tag"])
        _set(draft_form, "custom_kind", ["secret", "plain"])
        _set(
            draft_form,
            "custom_desc",
            ["Legacy extra description", "Legacy plain description"],
        )
        return draft_form

    # Ordinary create accepts the extra schema plus fresh required typed values.
    draft = _clean_draft()
    _set(draft, "name", "Typed Legacy Child")
    _set(draft, "field__api_key_or_token__service", "Fresh Service")
    _set(draft, "field__api_key_or_token__base_url", "https://fresh.example.test")
    _set(draft, "field__api_key_or_token__token", NEW_SECRET)
    _set(draft, "custom_value", ["CHILD_LEGACY_SECRET", "CHILD_TAG"])
    response = _post(client, "/entries", draft)
    if response.status_code != 303:
        # Submitting a partial typed form must not leave a half-created entry.
        assert response.status_code == 400
        assert CANARY not in response.text
        assert "Typed Legacy Child" not in {
            e.name for e in app.state.hub.vault.list_entries()
        }
        pytest.fail("duplicate draft with typed legacy extras was rejected")
    child_id = _entry_id(response.headers["location"])
    child = app.state.hub.vault.get_entry(child_id, reveal_secrets=True)
    by_label = {f.label: f for f in child.fields}
    assert child.name == "Typed Legacy Child"
    assert child.type == "api_key_or_token"
    assert by_label["service"].value == "Fresh Service"
    assert by_label["base_url"].value == "https://fresh.example.test"
    assert by_label["token"].value == NEW_SECRET
    assert by_label["legacy_extra"].kind == "secret"
    assert by_label["legacy_extra"].value == "CHILD_LEGACY_SECRET"
    assert by_label["legacy_extra"].description == "Legacy extra description"
    assert by_label["legacy_plain, tag"].kind == "plain"
    assert by_label["legacy_plain, tag"].value == "CHILD_TAG"
    assert by_label["legacy_plain, tag"].description == "Legacy plain description"
    assert child.allowed_modes == {"owner_only"}
    assert child.allowed_token_ids == []
    assert child.aliases == []
    assert child.description == ""
    assert child.usage_notes == ""
    assert child.environment is None

    # Source typed entry is untouched.
    source_after = app.state.hub.vault.get_entry(source.id, reveal_secrets=True)
    assert source_after.revision == 1
    assert source_after.allowed_token_ids == [token.id]
    source_values = {f.label: f.value for f in source_after.fields}
    assert source_values["token"] == CANARY
    assert source_values["legacy_extra"] == CANARY_TWO
    assert source_values["service"] == "Legacy Service"

    # An empty typed draft fails safe without creating an entry.
    blank_draft = _clean_draft()
    _set(blank_draft, "name", "Typed Legacy Blank")
    blank = _post(client, "/entries", blank_draft)
    assert blank.status_code == 400
    for forbidden in (CANARY, CANARY_TWO):
        assert forbidden not in blank.text
    assert "Typed Legacy Blank" not in {
        e.name for e in app.state.hub.vault.list_entries()
    }


def test_edit_order_includes_newly_added_optional_typed_field(
    owner_site: tuple[TestClient, Any, str],
) -> None:
    client, app, _csrf = owner_site
    entry = _create_other(
        app,
        "New Typed And Custom Entry",
        [
            {"label": "keep_plain", "kind": "plain", "value": "keep", "description": "p"},
            {"label": "keep_secret", "kind": "secret", "value": CANARY, "description": "s"},
        ],
    )
    form = _form(client.get(f"/entries/{entry.id}/edit").text)
    # Add the optional typed ip_address field and a new custom secret row in
    # the same submit. field_order names custom labels only; the declared
    # typed field never moves and custom fields follow after it.
    _set(form, "field__edit__ip_address", "192.0.2.30")
    _append(form, "custom_label", "new_custom")
    _append(form, "custom_kind", "secret")
    _append(form, "custom_value", NEW_SECRET)
    _append(form, "custom_desc", "new custom desc")
    _set(
        form,
        "field_order",
        json.dumps(["new_custom", "keep_plain", "keep_secret"]),
    )
    response = _post(client, f"/entries/{entry.id}/edit", form)
    assert response.status_code == 303
    after = app.state.hub.vault.get_entry(entry.id, reveal_secrets=True)
    assert [f.label for f in after.fields] == [
        "ip_address",
        "new_custom",
        "keep_plain",
        "keep_secret",
    ]
    by_label = {f.label: f for f in after.fields}
    assert by_label["ip_address"].value == "192.0.2.30"
    assert by_label["new_custom"].value == NEW_SECRET
    assert by_label["keep_secret"].value == CANARY
    # No two fields share a stored position (the new optional typed field
    # must not collide with the newly ordered custom rows).
    rows = app.state.hub.vault._require_unlocked().query(
        "SELECT label, position FROM fields WHERE entry_id = ? ORDER BY position, label",
        (entry.id,),
    )
    positions = [int(row["position"]) for row in rows]
    assert len(set(positions)) == len(positions), positions
    # The order is stable on re-read.
    again = app.state.hub.vault.get_entry(entry.id, reveal_secrets=True)
    assert [f.label for f in again.fields] == [f.label for f in after.fields]
