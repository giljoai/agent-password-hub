"""The Edit page: every setting of an entry on one page, saved together or not at all."""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

import pytest
from conftest import CANARY, make_api_entry
from fastapi.testclient import TestClient
from test_credential_editor import _append, _Form, _form, _post, _set, _values
from test_delete_and_tool_changes import _site
from test_website import _new_page, _setup_and_sign_in, browser, live_site  # noqa: F401  (fixtures)

from password_hub.approvals import needs_approval
from password_hub.errors import ValidationError

NEW = "SYNTH_EDIT_PAGE_NEW_0001"


class Site:
    def __init__(self, client: TestClient, vault: Any) -> None:
        self.client, self.vault = client, vault

    def form(self, entry_id: str) -> _Form:
        page = self.client.get(f"/entries/{entry_id}/edit")
        assert page.status_code == 200 and CANARY not in page.text
        return _form(page.text)

    def save(self, entry_id: str, form: _Form, status: int = 303) -> Any:
        answer = _post(self.client, f"/entries/{entry_id}/edit", form)
        assert answer.status_code == status, answer.text[:3000]
        assert CANARY not in answer.text and NEW not in answer.text
        return answer

    def fields(self, entry_id: str) -> dict[str, Any]:
        entry = self.vault.get_entry(entry_id, reveal_secrets=True)
        return {f.label: f for f in entry.fields}


@pytest.fixture()
def site(tmp_path: Any) -> Iterator[Site]:
    client, app, _csrf = _site(tmp_path)
    with client:
        yield Site(client, app.state.hub.vault)


def _own(vault: Any, **kwargs: Any) -> Any:
    return vault.create_entry(
        name="OWN", entry_type="other",
        fields=[
            {"label": "key", "kind": "secret", "value": CANARY, "description": "the key"},
            {"label": "note", "kind": "plain", "value": "line one\nline two"},
        ],
        **kwargs,
    )


def _facts(vault: Any, entry_id: str) -> Any:
    entry = vault.get_entry(entry_id, reveal_secrets=True)
    return (
        entry.name, entry.description, entry.aliases, entry.usage_notes, entry.environment,
        entry.allowed_modes, entry.allowed_token_ids,
        [(f.id, f.label, f.kind, f.value, f.description, len(f.versions)) for f in entry.fields],
    )


@pytest.mark.parametrize("access", ["none", "all", "chosen"])
def test_saving_without_a_change_changes_nothing(site: Site, access: str) -> None:
    vault = site.vault
    tool, _ = vault.create_token("laptop", entry_scope="all_active")
    allowed = {"none": [], "all": None, "chosen": [tool.id]}[access]
    own = _own(
        vault, allowed_token_ids=allowed, description="d\ne", aliases=["a", "b"],
        usage_notes="n", environment="lab",
    )
    api = make_api_entry(vault, "API", allowed_token_ids=allowed)
    for entry in (own, api):
        site.save(entry.id, site.form(entry.id))  # adds the "false" switch of an API entry
        before = _facts(vault, entry.id)
        site.save(entry.id, site.form(entry.id))
        assert _facts(vault, entry.id) == before
    assert site.fields(own.id)["note"].value == "line one\nline two"
    assert vault.get_entry(own.id).description.split() == ["d", "e"]


def test_one_save_changes_every_setting(site: Site) -> None:
    vault = site.vault
    tool, _ = vault.create_token("laptop", entry_scope="selected_only", entry_limit=[])
    entry = make_api_entry(vault, "API", allowed_token_ids=[])
    form = site.form(entry.id)
    for name, value in {
        "name": "RENAMED", "description": "new text", "aliases": "one\ntwo",
        "usage_notes": "hint", "environment": "production", "who": "chosen",
        "allowed_token_ids": tool.id, "modes": ["hub"], "ask_first": "1", "allow_writes": "1",
        "field__edit__base_url": "https://new.example.test", "field__edit__token": NEW,
        "field__edit__attach_mode": "query", "desc__edit__token": "the new key",
    }.items():
        _set(form, name, value)
    site.save(entry.id, form)
    after, fields = vault.get_entry(entry.id), site.fields(entry.id)
    assert (after.name, after.description, after.aliases) == ("RENAMED", "new text", ["one", "two"])
    assert (after.usage_notes, after.environment) == ("hint", "production")
    assert (after.allowed_modes, after.allowed_token_ids) == ({"hub"}, [tool.id])
    assert needs_approval(after) and fields["allow_writes"].value == "true"
    assert fields["base_url"].value == "https://new.example.test"
    assert fields["attach_mode"].value == "query"
    assert (fields["token"].value, fields["token"].description) == (NEW, "the new key")
    assert [v.value for v in fields["token"].versions].count(CANARY) == 1  # the old one is kept
    # A ticked tool with its own list gets the entry on that list too.
    assert vault.get_token(tool.id).entry_limit == [entry.id]
    # The page shows what is saved, and the switches turn off again.
    form = site.form(entry.id)
    assert _values(form, "ask_first") == _values(form, "allow_writes") == ["1"]
    _set(form, "ask_first", None)
    _set(form, "allow_writes", None)
    site.save(entry.id, form)
    assert not needs_approval(vault.get_entry(entry.id))
    assert site.fields(entry.id)["allow_writes"].value == "false"


def test_a_new_field_name_keeps_the_value_and_its_older_versions(site: Site) -> None:
    entry = _own(site.vault)
    before = site.fields(entry.id)
    form = site.form(entry.id)
    _set(form, "rename__key", "api_key")
    _set(form, "field__edit__key", NEW)
    _set(form, "field_order", '["note", "api_key"]')
    site.save(entry.id, form)
    after = site.fields(entry.id)
    assert list(after) == ["note", "api_key"]
    assert after["api_key"].id == before["key"].id and after["api_key"].value == NEW
    assert {v.value for v in after["api_key"].versions} == {CANARY, NEW}


@pytest.mark.parametrize("name", ["", "note", "ask_first", "ip_address"])
def test_a_bad_field_name_saves_nothing(site: Site, name: str) -> None:
    entry = _own(site.vault)
    before = _facts(site.vault, entry.id)
    form = site.form(entry.id)
    _set(form, "rename__key", name)
    _set(form, "field__edit__key", NEW)
    _set(form, "name", "OTHER NAME")
    answer = site.save(entry.id, form, 400)
    assert _facts(site.vault, entry.id) == before
    # The texts come back, the typed secret does not (checked in save).
    assert _values(_form(answer.text), "name") == ["OTHER NAME"]


def test_a_type_field_cannot_get_a_new_name_or_go_away(site: Site) -> None:
    entry = make_api_entry(site.vault, "API")
    before = _facts(site.vault, entry.id)
    form = site.form(entry.id)
    _append(form, "rename__token", "stolen")
    site.save(entry.id, form, 400)
    form = site.form(entry.id)
    _append(form, "remove_fields", "token")
    site.save(entry.id, form, 400)
    with pytest.raises(ValidationError):
        site.vault.update_entry(
            entry.id, expected_revision=entry.revision, rename_fields={"token": "x"}
        )
    assert _facts(site.vault, entry.id) == before


def test_a_new_field_cannot_take_a_name_that_is_in_use(site: Site) -> None:
    """Also not the name of a field that goes away in the same save: its value was lost."""
    entry = _own(site.vault)
    before = _facts(site.vault, entry.id)
    for label in ("key", "ask_first"):
        form = site.form(entry.id)
        _set(form, "remove_fields", "key")
        for name, value in (("label", label), ("kind", "secret"), ("value", NEW), ("desc", "")):
            _append(form, f"custom_{name}", value)
        site.save(entry.id, form, 400)
    assert _facts(site.vault, entry.id) == before


def test_a_change_made_meanwhile_is_never_overwritten(site: Site) -> None:
    entry = _own(site.vault)
    form = site.form(entry.id)
    site.vault.update_entry(entry.id, expected_revision=1, description="from another window")
    # First an error, then the corrected form: the old revision must survive the error page.
    _set(form, "rename__key", "")
    refused = _form(site.save(entry.id, form, 400).text)
    assert _values(refused, "expected_revision") == ["1"]
    page = site.save(entry.id, refused, 409).text
    assert "from another window" in page
    assert site.vault.get_entry(entry.id).description == "from another window"


def test_an_error_keeps_the_choices_of_step_four(site: Site) -> None:
    entry = _own(site.vault, allowed_token_ids=[])
    form = site.form(entry.id)
    _set(form, "who", "all")
    _set(form, "modes", None)
    _set(form, "ask_first", "1")
    refused = _form(site.save(entry.id, form, 400).text)
    assert _values(refused, "who") == ["all"] and _values(refused, "ask_first") == ["1"]
    assert site.vault.get_entry(entry.id).allowed_token_ids == []


def test_ssh_sudo_switch(site: Site) -> None:
    entry = site.vault.create_entry(
        name="SSH", entry_type="ssh_access",
        fields=[
            {"label": "host", "kind": "plain", "value": "host.example.test"},
            {"label": "username", "kind": "plain", "value": "synthetic"},
            {"label": "private_key", "kind": "secret", "value": CANARY},
        ],
    )
    form = site.form(entry.id)
    assert _values(form, "allow_sudo") == []
    _set(form, "allow_sudo", "1")
    site.save(entry.id, form)
    assert site.fields(entry.id)["allow_sudo"].value == "true"
    assert _values(site.form(entry.id), "allow_sudo") == ["1"]


def test_owner_edits_an_entry_in_the_browser(live_site: Any, browser: Any) -> None:  # noqa: F811
    base, app = live_site
    context, page = _new_page(browser)
    errors: list[str] = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    try:
        _setup_and_sign_in(page, base)
        vault = app.state.hub.vault
        entry = _own(vault)
        page.goto(f"{base}/entries/{entry.id}")
        page.get_by_role("link", name="Edit", exact=True).click()
        page.wait_for_url(re.compile(r"/edit$"))
        page.fill("#name", "EDITED")
        page.fill("input[name='rename__key']", "api_key")
        page.fill("textarea[name='field__edit__key']", NEW)
        page.locator("[data-custom-label='key'] [data-move-field='down']").click()
        page.click("[data-add-custom-row]")
        page.locator("input[name='custom_label']").fill("second")
        page.locator("textarea[name='custom_value']").fill(CANARY)
        page.check("input[name='who'][value='all']")
        page.check("input[name='ask_first']")
        page.click("text=Check the real access")
        page.wait_for_function(
            "() => { const t = document.getElementById('access-preview-result');"
            " return !t.hidden && t.textContent !== 'Checking…'; }"
        )
        assert "failed" not in page.inner_text("#access-preview-result").lower()
        page.click("text=Save changes")
        page.wait_for_url(re.compile(r"notice=updated"))
        saved = vault.get_entry(entry.id, reveal_secrets=True)
        assert saved.name == "EDITED" and needs_approval(saved)
        labels = [f.label for f in saved.fields if f.label != "ask_first"]
        assert labels == ["note", "api_key", "second"]
        values = {f.label: f.value for f in saved.fields}
        assert values["api_key"] == NEW and values["second"] == CANARY
        assert not errors
    finally:
        context.close()
