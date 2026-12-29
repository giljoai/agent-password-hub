"""Delete a retired entry for good, rename a token and change its entries.

Each test checks the stored state after the call, not only the answer.
"""

from __future__ import annotations

import re
from typing import Any

import pytest
from conftest import CANARY, make_api_entry
from fastapi.testclient import TestClient
from test_owner_api import api as api  # noqa: F401  (fixture)
from test_owner_api import headers, make_entry, sign_in

from password_hub import Vault
from password_hub.errors import ConflictError, HubError, NotFoundError, ValidationError


def _retired(vault: Vault, name: str = "EXAMPLE_API") -> Any:
    entry = make_api_entry(vault, name)
    return vault.retire_entry(entry.id, expected_revision=entry.revision)


def test_delete_needs_a_retired_entry_and_the_exact_name(vault: Vault) -> None:
    entry = make_api_entry(vault)
    with pytest.raises(ValidationError, match="Retire the entry first"):
        vault.delete_entry(entry.id, expected_revision=entry.revision, confirm_name=entry.name)
    retired = vault.retire_entry(entry.id, expected_revision=entry.revision)
    with pytest.raises(ValidationError, match="exact entry name"):
        vault.delete_entry(retired.id, expected_revision=retired.revision, confirm_name="other")
    with pytest.raises(ConflictError):
        vault.delete_entry(retired.id, expected_revision=entry.revision, confirm_name=entry.name)
    assert vault.get_entry(entry.id).state == "retired"


def test_delete_removes_the_entry_its_secret_and_its_versions(vault: Vault) -> None:
    retired = _retired(vault)
    db = vault._require_unlocked()
    assert db.query("SELECT 1 FROM fields WHERE entry_id = ?", (retired.id,))
    assert db.query("SELECT 1 FROM field_versions")
    vault.delete_entry(retired.id, expected_revision=retired.revision, confirm_name=retired.name)
    with pytest.raises(NotFoundError):
        vault.get_entry(retired.id)
    assert not db.query("SELECT 1 FROM fields WHERE entry_id = ?", (retired.id,))
    assert not db.query("SELECT 1 FROM field_versions")
    assert all(e.id != retired.id for e in vault.list_entries(include_retired=True))
    # The record keeps the name and nothing of the value.
    [event] = [e for e in vault.list_activity(limit=50) if e.action == "entry_deleted"]
    assert event.entry_name == retired.name and CANARY not in repr(event)


def test_delete_takes_the_entry_out_of_each_token_list(vault: Vault) -> None:
    keep = make_api_entry(vault, "KEEP_API")
    retired = _retired(vault, "GONE_API")
    token, _raw = vault.create_token(
        "laptop", entry_scope="selected_only", entry_limit=[keep.id, retired.id]
    )
    vault.delete_entry(retired.id, expected_revision=retired.revision, confirm_name=retired.name)
    assert vault.get_token(token.id).entry_limit == [keep.id]


def test_rename_token_keeps_the_token_value(vault: Vault) -> None:
    token, raw = vault.create_token("laptop", entry_scope="all_active")
    renamed = vault.rename_token(token.id, "  desktop  ")
    assert renamed.name == "desktop" and vault.get_token(token.id).name == "desktop"
    assert vault.authenticate_token(raw).id == token.id
    with pytest.raises(ValidationError):
        vault.rename_token(token.id, "   ")
    [event] = [e for e in vault.list_activity(limit=50) if e.action == "token_renamed"]
    assert event.token_name == "desktop" and event.field == "laptop"


def test_change_token_entries_opens_and_closes_real_access(vault: Vault) -> None:
    first = make_api_entry(vault, "FIRST_API")
    second = make_api_entry(vault, "SECOND_API")
    token, raw = vault.create_token("laptop", entry_scope="selected_only", entry_limit=[first.id])
    tokens = vault._get_tokens()
    assert not tokens.can_access_entry(vault.get_token(token.id), second)
    vault.set_token_entries(token.id, entry_scope="selected_only", entry_limit=[second.id])
    fresh = vault.get_token(token.id)
    assert tokens.can_access_entry(fresh, second) and not tokens.can_access_entry(fresh, first)
    vault.set_token_entries(token.id, entry_scope="all_active", entry_limit=None)
    assert vault.get_token(token.id).entry_limit is None
    with pytest.raises(ValidationError):
        vault.set_token_entries(token.id, entry_scope="all_active", entry_limit=[first.id])
    assert vault.authenticate_token(raw).id == token.id
    vault.revoke_token(token.id)
    with pytest.raises(HubError, match="revoked"):
        vault.set_token_entries(token.id, entry_scope="selected_only", entry_limit=[])


def test_api_delete_needs_csrf_and_fresh_password(api: tuple[TestClient, Any]) -> None:  # noqa: F811
    client, _app = api
    csrf = sign_in(client, already_bootstrapped=False)
    entry = make_entry(client, csrf)
    retired = client.post(
        f"/api/v1/entries/{entry['id']}/retire",
        json={"expected_revision": entry["revision"]},
        headers=headers(csrf),
    ).json()["entry"]
    body = {"expected_revision": retired["revision"], "confirm_name": retired["name"]}
    assert client.post(f"/api/v1/entries/{entry['id']}/delete", json=body).status_code == 403
    done = client.post(f"/api/v1/entries/{entry['id']}/delete", json=body, headers=headers(csrf))
    assert done.status_code == 200 and done.json()["deleted"]["name"] == retired["name"]
    assert client.get(f"/api/v1/entries/{entry['id']}").status_code == 404


def test_api_rename_and_change_entries(api: tuple[TestClient, Any]) -> None:  # noqa: F811
    client, _app = api
    csrf = sign_in(client, already_bootstrapped=False)
    entry = make_entry(client, csrf)
    token = client.post(
        "/api/v1/tokens", json={"name": "laptop"}, headers=headers(csrf)
    ).json()["token"]
    renamed = client.patch(
        f"/api/v1/tokens/{token['id']}/name", json={"name": "desktop"}, headers=headers(csrf)
    )
    assert renamed.status_code == 200 and renamed.json()["token"]["name"] == "desktop"
    changed = client.patch(
        f"/api/v1/tokens/{token['id']}/entries",
        json={"entry_scope": "selected_only", "entry_limit": [entry["id"]]},
        headers=headers(csrf),
    )
    assert changed.status_code == 200 and changed.json()["token"]["entry_limit"] == [entry["id"]]
    assert client.patch(
        f"/api/v1/tokens/{token['id']}/name", json={"name": "x"}
    ).status_code == 403


# ---- the owner website -----------------------------------------------------


def _site(tmp_path: Any) -> tuple[TestClient, Any, str]:
    from test_website_fixes import _client, _sign_in

    client, app = _client(tmp_path)
    return client, app, _sign_in(client)


def test_site_tool_page_renames_and_changes_entries(tmp_path: Any) -> None:
    client, app, csrf = _site(tmp_path)
    with client:
        vault = app.state.hub.vault
        first = make_api_entry(vault, "FIRST_API")
        second = make_api_entry(vault, "SECOND_API")
        token, _raw = vault.create_token(
            "laptop", entry_scope="selected_only", entry_limit=[first.id], client_name="Codex"
        )
        page = client.get(f"/tokens/{token.id}")
        assert page.status_code == 200
        assert "Which entries it can interact with" in page.text and "Its end date" in page.text
        assert "Never ends" in page.text and "pill-red" in page.text
        refused = client.post(f"/tokens/{token.id}/name", data={"name": "desktop"})
        assert refused.status_code in {400, 403} and vault.get_token(token.id).name == "laptop"
        saved = client.post(
            f"/tokens/{token.id}/name",
            data={"csrf_token": csrf, "name": "desktop"},
            follow_redirects=False,
        )
        assert saved.status_code == 303 and vault.get_token(token.id).name == "desktop"
        saved = client.post(
            f"/tokens/{token.id}/entries",
            data={"csrf_token": csrf, "entry_scope": "selected_only", "entry_limit": [second.id]},
            follow_redirects=False,
        )
        assert saved.status_code == 303 and vault.get_token(token.id).entry_limit == [second.id]
        saved = client.post(
            f"/tokens/{token.id}/entries",
            data={"csrf_token": csrf, "entry_scope": "all_active", "entry_limit": [second.id]},
            follow_redirects=False,
        )
        assert saved.status_code == 303 and vault.get_token(token.id).entry_limit is None
        saved = client.post(
            f"/tokens/{token.id}/expiry",
            data={"csrf_token": csrf, "expires_in_days": "30", "back": "tool"},
            follow_redirects=False,
        )
        assert saved.headers["location"].startswith(f"/tokens/{token.id}")
        assert "pill-red" not in client.get(f"/tokens/{token.id}").text
        assert client.get("/tokens/not-a-token").status_code == 404


def test_site_retired_list_and_delete_warning(tmp_path: Any) -> None:
    client, app, _csrf = _site(tmp_path)
    with client:
        vault = app.state.hub.vault
        active = make_api_entry(vault, "ACTIVE_API")
        retired = _retired(vault, "GONE_API")
        listing = client.get("/settings/retired")
        assert listing.status_code == 200
        assert "GONE_API" in listing.text and "ACTIVE_API" not in listing.text
        assert f"/entries/{retired.id}/delete" in listing.text
        warning = client.get(f"/entries/{retired.id}/delete")
        assert warning.status_code == 200 and "You cannot bring it back" in warning.text
        assert CANARY not in warning.text and CANARY not in listing.text
        assert client.get(f"/entries/{active.id}/delete").status_code == 409
        assert "Retired entries" in client.get("/settings").text


def test_site_entries_list_pages_and_who_can_use(tmp_path: Any) -> None:
    client, app, _csrf = _site(tmp_path)
    with client:
        vault = app.state.hub.vault
        for number in range(12):
            make_api_entry(vault, f"ENTRY_{number:02d}")
        closed = make_api_entry(vault, "CLOSED_API", allowed_modes={"owner_only"})
        token, _raw = vault.create_token("laptop", entry_scope="all_active", client_name="Codex")
        chosen = vault.get_entry_by_name("ENTRY_00")
        vault.update_entry(
            chosen.id, expected_revision=chosen.revision, allowed_token_ids=[token.id]
        )
        first = client.get("/entries", params={"per": "10"})
        assert "1 to 10 of 13 entries" in first.text and 'rel="next"' in first.text
        second = client.get("/entries", params={"per": "10", "page": "2"})
        assert "11 to 13 of 13 entries" in second.text and 'rel="prev"' in second.text
        assert "1 to 13 of 13" in client.get("/entries", params={"per": "7"}).text  # not offered
        none = client.get("/entries", params={"who": "none"})
        assert closed.name in none.text and "ENTRY_01" not in none.text and "No tools" in none.text
        picked = client.get("/entries", params={"who": "chosen"})
        assert "ENTRY_00" in picked.text and "ENTRY_01" not in picked.text
        assert "codex.svg" in picked.text
        assert "All tools" in client.get("/entries", params={"who": "all"}).text


def test_site_entry_cards_save_one_part_each(tmp_path: Any) -> None:
    client, app, csrf = _site(tmp_path)
    with client:
        vault = app.state.hub.vault
        entry = make_api_entry(vault, "CARD_API")
        fixed, _ = vault.create_token("fixed", entry_scope="selected_only", entry_limit=[])
        wide, _ = vault.create_token("wide", entry_scope="all_active", client_name="Codex")
        path = f"/entries/{entry.id}"

        def send(part: str, **data: Any) -> Any:
            revision = vault.get_entry(entry.id).revision
            body = {"csrf_token": csrf, "expected_revision": str(revision), **data}
            return client.post(f"{path}/{part}", data=body, follow_redirects=False)

        page = client.get(path).text
        assert "Who can use it" in page and "Where the key works" in page and CANARY not in page
        # The owner's words, not the stored labels: "Key" and "Service name".
        assert ">Key<" in page and "Service name" in page and "api.example.test" in page

        # Name and description: one small save each, and nothing else changes.
        assert send("name", name="CARD_API_2").status_code == 303
        assert send("description", description="For the card test").status_code == 303
        saved = vault.get_entry(entry.id, reveal_secrets=True)
        assert (saved.name, saved.description) == ("CARD_API_2", "For the card test")
        assert saved.usage_notes == entry.usage_notes and saved.aliases == entry.aliases
        assert send("name", name="  ").status_code == 400
        assert vault.get_entry(entry.id).name == "CARD_API_2"

        # Who can use it: a chosen list, all tools, then no tools.
        chosen = send("access", who="chosen", modes="hub", allowed_token_ids=wide.id)
        assert chosen.status_code == 303
        saved = vault.get_entry(entry.id)
        assert saved.allowed_token_ids == [wide.id] and saved.allowed_modes == {"hub"}
        opened = client.get(f"{path}?change=access").text
        assert "A tick also adds this entry to the list of this tool" in opened
        # A tick on a tool with a fixed list adds the entry to that list in the same save.
        both = send("access", who="chosen", modes="hub", allowed_token_ids=[wide.id, fixed.id])
        assert both.status_code == 303
        assert vault.get_token(fixed.id).entry_limit == [entry.id]
        assert vault._get_tokens().can_access_entry(
            vault.get_token(fixed.id), vault.get_entry(entry.id)
        )
        assert send("access", who="all", modes=["hub", "fetch"]).status_code == 303
        saved = vault.get_entry(entry.id)
        assert saved.allowed_token_ids is None and saved.allowed_modes == {"hub", "fetch"}
        assert send("access", who="chosen").status_code == 400  # no way of use chosen
        assert send("access", who="none").status_code == 303
        closed = vault.get_entry(entry.id)
        assert closed.allowed_token_ids == []
        for token in (fixed, wide):
            assert not vault._get_tokens().can_access_entry(vault.get_token(token.id), closed)
        assert "No tools" in client.get(path).text
        opened = client.get(f"{path}?change=access").text
        assert re.search(r'value="none" checked', opened)

        # Replace the secret: the new value is saved, the old one stays in the history.
        assert send("secret", field="token", value="SYNTH_NEW_VALUE_0002").status_code == 303
        fresh = vault.get_entry(entry.id, reveal_secrets=True)
        assert next(f.value for f in fresh.fields if f.label == "token") == "SYNTH_NEW_VALUE_0002"
        assert send("secret", field="service", value="x").status_code == 400  # not a secret
        plain = vault.get_entry(entry.id)
        assert next(f.value for f in plain.fields if f.label == "service") == "Example API"
        assert send("secret", field="token", value="").status_code == 400
        after = client.get(path).text
        assert "SYNTH_NEW_VALUE_0002" not in after and CANARY not in after

        # An old page cannot overwrite a newer entry, and a form without CSRF does nothing.
        stale = client.post(
            f"{path}/name",
            data={"csrf_token": csrf, "expected_revision": "1", "name": "STALE"},
        )
        assert stale.status_code == 409 and "changed after you opened the page" in stale.text
        forged = client.post(
            f"{path}/name",
            data={"expected_revision": str(vault.get_entry(entry.id).revision), "name": "FORGED"},
        )
        assert forged.status_code in {400, 403}
        assert vault.get_entry(entry.id).name == "CARD_API_2"


def test_site_retired_entry_page_offers_bring_back_and_delete(tmp_path: Any) -> None:
    client, app, _csrf = _site(tmp_path)
    with client:
        vault = app.state.hub.vault
        retired = _retired(vault, "GONE_API")
        page = client.get(f"/entries/{retired.id}?change=access").text
        assert "This entry is retired" in page and "Bring back" in page
        assert f"/entries/{retired.id}/delete" in page
        assert 'id="access-form"' not in page and "Retire entry" not in page


# ---- Add entry: one form, one question about access ---------------------------


def _add(client: TestClient, csrf: str, name: str, **data: Any) -> Any:
    body = {
        "csrf_token": csrf, "entry_type": "api_key_or_token", "name": name,
        "field__api_key_or_token__service": "Example",
        "field__api_key_or_token__base_url": "https://api.example.test",
        "field__api_key_or_token__token": CANARY,
        **data,
    }
    return client.post("/entries", data=body, follow_redirects=False)


def test_add_entry_maps_who_can_use_it(tmp_path: Any) -> None:
    client, app, csrf = _site(tmp_path)
    with client:
        vault = app.state.hub.vault
        fixed, _ = vault.create_token("fixed", entry_scope="selected_only", entry_limit=[])
        wide, _ = vault.create_token("wide", entry_scope="all_active")

        # "No tools" wins over anything else the form still holds.
        closed = _add(
            client, csrf, "CLOSED", who="none", modes=["hub", "fetch"],
            allowed_token_ids=wide.id, allow_writes="1",
        )
        assert closed.status_code == 303
        entry = vault.get_entry_by_name("CLOSED")
        assert entry.allowed_token_ids == [] and entry.allowed_modes == {"hub", "fetch"}
        for token in (fixed, wide):
            assert not vault._get_tokens().can_access_entry(vault.get_token(token.id), entry)
        assert all(f.label != "allow_writes" for f in entry.fields)

        assert _add(client, csrf, "OPEN", who="all", modes="hub").status_code == 303
        entry = vault.get_entry_by_name("OPEN")
        assert entry.allowed_token_ids is None and entry.allowed_modes == {"hub"}
        assert next(f.value for f in entry.fields if f.label == "allow_writes") == "false"

        chosen = _add(
            client, csrf, "CHOSEN", who="chosen", modes="hub", allow_writes="1",
            allowed_token_ids=[fixed.id],
        )
        assert chosen.status_code == 303
        entry = vault.get_entry_by_name("CHOSEN")
        assert entry.allowed_token_ids == [fixed.id]
        assert next(f.value for f in entry.fields if f.label == "allow_writes") == "true"
        assert vault.get_token(fixed.id).entry_limit == [entry.id]
        assert not vault._get_tokens().can_access_entry(vault.get_token(wide.id), entry)


def test_add_entry_error_saves_nothing_and_never_shows_the_secret(tmp_path: Any) -> None:
    client, app, csrf = _site(tmp_path)
    with client:
        vault = app.state.hub.vault
        fixed, _ = vault.create_token("fixed", entry_scope="selected_only", entry_limit=[])
        # The second tool does not exist: the entry and the first list must both stay unsaved.
        broken = _add(
            client, csrf, "BROKEN", who="chosen", modes="hub", description="kept text",
            allowed_token_ids=[fixed.id, "no-such-tool"],
        )
        assert broken.status_code >= 400
        assert all(e.name != "BROKEN" for e in vault.list_entries())
        assert vault.get_token(fixed.id).entry_limit == []
        assert CANARY not in broken.text
        assert "kept text" in broken.text and 'value="BROKEN"' in broken.text
        assert _add(client, csrf, "X", who="everyone", modes="hub").status_code == 400
        assert _add(client, csrf, "X", who="all").status_code == 400  # no way of use


def test_add_ssh_entry_without_a_key_then_make_one(tmp_path: Any) -> None:
    client, app, csrf = _site(tmp_path)
    with client:
        saved = client.post(
            "/entries",
            data={
                "csrf_token": csrf, "entry_type": "ssh_access", "name": "NEW_SSH", "who": "none",
                "field__ssh_access__host": "host.example.test",
                "field__ssh_access__username": "deploy",
            },
            follow_redirects=False,
        )
        assert saved.status_code == 303
        vault = app.state.hub.vault
        entry = vault.get_entry_by_name("NEW_SSH")
        # The owner lands on the page that makes the key, and can rename before that.
        assert "change=connection" in saved.headers["location"]
        page = client.get(f"/entries/{entry.id}?change=connection").text
        assert "data-ssh-generate" in page and "PRIVATE KEY" not in page
        first = vault.get_entry(entry.id, reveal_secrets=True)
        unused = next(f.value for f in first.fields if f.label == "private_key")
        made = client.post(
            f"/api/v1/entries/{entry.id}/ssh/generate-key",
            json={"expected_revision": entry.revision}, headers=headers(csrf),
        )
        assert made.status_code == 200, made.text
        fresh = vault.get_entry(entry.id, reveal_secrets=True)
        key = next(f.value for f in fresh.fields if f.label == "private_key")
        assert "PRIVATE KEY" in str(key) and key != unused


def test_details_card_saves_its_part_and_keeps_the_rest(tmp_path: Any) -> None:
    client, app, csrf = _site(tmp_path)
    with client:
        vault = app.state.hub.vault
        entry = make_api_entry(vault, "DETAIL_API", environment="lab")
        path = f"/entries/{entry.id}"

        def send(**data: Any) -> Any:
            body = {
                "csrf_token": csrf, "aliases": "one\ntwo", "usage_notes": "new notes",
                "expected_revision": str(vault.get_entry(entry.id).revision), **data,
            }
            return client.post(f"{path}/details", data=body, follow_redirects=False)

        page = client.get(f"{path}?change=details").text
        assert 'name="plain__service"' in page and 'name="plain__ip_address"' in page
        # Secrets and the Connection values have their own cards.
        assert 'name="plain__token"' not in page and 'name="plain__base_url"' not in page
        assert CANARY not in page

        saved = send(
            plain__service="New name", plain__ip_address="", plain__token="x",
            plain__base_url="https://evil.example.test", environment="test",
            custom_label=["own_secret", "own_plain"], custom_kind=["secret", "plain"],
            custom_value=["SYNTH_OWN_0001", "readable"], custom_desc=["", "what it is"],
        )
        assert saved.status_code == 303, saved.text
        fresh = vault.get_entry(entry.id, reveal_secrets=True)
        values = {f.label: f.value for f in fresh.fields}
        assert values["service"] == "New name" and values["own_secret"] == "SYNTH_OWN_0001"
        assert values["own_plain"] == "readable" and "ip_address" not in values
        # A forged value for a secret or for the address changes nothing.
        assert values["token"] == CANARY and values["base_url"] == "https://api.example.test"
        assert fresh.aliases == ["one", "two"] and fresh.usage_notes == "new notes"
        assert fresh.environment == "test" and fresh.description == entry.description
        assert fresh.allowed_modes == entry.allowed_modes
        assert fresh.allowed_token_ids == entry.allowed_token_ids

        assert send(remove_fields="token").status_code == 400  # only the owner's own fields
        assert send(custom_label="service", custom_value="x").status_code == 400
        assert send(custom_label="", custom_value="x").status_code == 400
        assert send(remove_fields="own_secret").status_code == 303
        labels = {f.label for f in vault.get_entry(entry.id).fields}
        assert "own_secret" not in labels and {"own_plain", "token", "service"} <= labels


def test_add_entry_takes_extra_fields_for_each_type(tmp_path: Any) -> None:
    client, app, csrf = _site(tmp_path)
    with client:
        extra = {
            "custom_label": ["second_key"], "custom_kind": ["secret"],
            "custom_value": ["SYNTH_EXTRA_0001"], "custom_desc": ["for tests"],
        }
        assert _add(client, csrf, "EXTRA", who="none", **extra).status_code == 303
        entry = app.state.hub.vault.get_entry_by_name("EXTRA", reveal_secrets=True)
        assert next(f.value for f in entry.fields if f.label == "second_key") == "SYNTH_EXTRA_0001"
        # After an error the field comes back with its name, and without its secret.
        again = _add(client, csrf, "EXTRA", who="none", **extra)
        assert again.status_code == 400 and 'value="second_key"' in again.text
        assert "SYNTH_EXTRA_0001" not in again.text


def test_access_card_does_not_undo_a_tool_list_the_owner_set(tmp_path: Any) -> None:
    """A tool ticked before keeps its own list; only a new tick adds to it."""
    client, app, csrf = _site(tmp_path)
    with client:
        vault = app.state.hub.vault
        entry = make_api_entry(vault, "KEEP_OUT_API")
        tool, _ = vault.create_token("fixed", entry_scope="selected_only", entry_limit=[entry.id])
        current = vault.get_entry(entry.id)
        vault.update_entry(
            entry.id, expected_revision=current.revision, allowed_token_ids=[tool.id]
        )
        vault.set_token_entries(tool.id, entry_scope="selected_only", entry_limit=[])
        saved = client.post(
            f"/entries/{entry.id}/access",
            data={
                "csrf_token": csrf, "who": "chosen", "modes": "fetch",
                "allowed_token_ids": tool.id, "original_allowed_token_ids": tool.id,
                "expected_revision": str(vault.get_entry(entry.id).revision),
            },
            follow_redirects=False,
        )
        assert saved.status_code == 303
        assert vault.get_token(tool.id).entry_limit == []
        tokens = vault._get_tokens()
        assert not tokens.can_access_entry(vault.get_token(tool.id), vault.get_entry(entry.id))


def test_add_a_secret_to_an_entry_that_has_none(tmp_path: Any) -> None:
    client, app, csrf = _site(tmp_path)
    with client:
        vault = app.state.hub.vault
        entry = vault.create_entry(name="EMPTY", entry_type="other", fields=[])
        path = f"/entries/{entry.id}"
        assert f"{path}?change=add_secret#secret" in client.get(path).text
        assert f'action="{path}/secret/add"' in client.get(f"{path}?change=add_secret").text

        def send(**data: str) -> Any:
            body = {"csrf_token": csrf, "label": "api_key", "value": CANARY,
                    "expected_revision": str(vault.get_entry(entry.id).revision), **data}
            return client.post(f"{path}/secret/add", data=body, follow_redirects=False)

        for bad in ({"label": " "}, {"value": ""}, {"label": "ask_first"},
                    {"label": "ip_address"}):
            refused = send(**bad)
            assert refused.status_code == 400 and CANARY not in refused.text
        assert send(csrf_token="wrong").status_code >= 400
        assert not vault.get_entry(entry.id).fields

        saved = send()
        assert saved.status_code == 303
        page = client.get(saved.headers["location"]).text
        assert "Replace secret" in page and CANARY not in page
        [field] = vault.get_entry(entry.id, reveal_secrets=True).fields
        assert (field.label, field.kind, field.value) == ("api_key", "secret", CANARY)
        # A second one is fine, and the same name never overwrites the first.
        assert send(value="other").status_code == 400
        assert send(label="second").status_code == 303
        stored = vault.get_entry(entry.id, reveal_secrets=True).fields
        assert [(f.label, f.value) for f in stored] == [("api_key", CANARY), ("second", CANARY)]


def test_add_entry_of_type_other_is_never_saved_empty(tmp_path: Any) -> None:
    client, app, csrf = _site(tmp_path)
    with client:
        body = {"csrf_token": csrf, "entry_type": "other", "name": "EMPTY", "who": "none",
                "custom_label": "", "custom_value": ""}
        refused = client.post("/entries", data=body, follow_redirects=False)
        assert refused.status_code == 400 and "Step 3 is empty" in refused.text
        assert not app.state.hub.vault.list_entries()
        body.update(custom_label="key", custom_value=CANARY)
        assert client.post("/entries", data=body, follow_redirects=False).status_code == 303


def test_details_card_cannot_set_a_connection_setting(tmp_path: Any) -> None:
    """An own field named like a connection setting is refused."""
    client, app, csrf = _site(tmp_path)
    with client:
        vault = app.state.hub.vault
        entry = make_api_entry(vault, "NO_SNEAK_API")
        for label in ("allow_writes", "header_name"):
            refused = client.post(
                f"/entries/{entry.id}/details",
                data={
                    "csrf_token": csrf, "custom_label": label, "custom_kind": "plain",
                    "custom_value": "true",
                    "expected_revision": str(vault.get_entry(entry.id).revision),
                },
            )
            assert refused.status_code == 400
        assert {f.label for f in vault.get_entry(entry.id).fields} == {
            f.label for f in entry.fields
        }


def test_delete_for_good_scrubs_the_file(tmp_path: Any) -> None:
    """Deleted values are overwritten, and the file has no free pages after.

    The vault file is encrypted, so the test cannot search its raw bytes. It checks the two
    settings that do the work instead: secure_delete on the connection, and no free pages
    left behind (VACUUM ran). Without secure_delete or VACUUM both checks fail.
    """
    from conftest import PASSWORD

    from password_hub import Vault

    vault, _ = Vault.create(tmp_path / "scrub.db", PASSWORD)
    with vault._require_unlocked().use() as conn:
        assert conn.execute("PRAGMA secure_delete").fetchone()[0] == 1
    entry = vault.create_entry(
        name="GONE", entry_type="other",
        fields=[{"label": "note", "kind": "secret", "value": "SYNTH_GONE_" + "x" * 4000}],
    )
    retired = vault.retire_entry(entry.id, expected_revision=entry.revision)
    vault.delete_entry(retired.id, expected_revision=retired.revision, confirm_name="GONE")
    with vault._require_unlocked().use() as conn:
        assert conn.execute("PRAGMA freelist_count").fetchone()[0] == 0
    vault.lock()
