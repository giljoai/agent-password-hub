"""Effective access preview witnesses (server-side + browser).

Synthetic fixtures only. These tests expect the agreed preview contract:

* ``access_preview(token, entry)`` returns the confirmed discover/hub/fetch
  and independent-grant decision shape.
* ``POST /tokens/preview-access`` evaluates a candidate new token against
  every existing entry (including retired).
* ``POST /entries/preview-access`` evaluates a candidate entry scope/modes
  overlay against every existing token.
* Saved views show token->entries and entry->tokens effective access.
* Preview requests carry only scope/ids/modes/grants/id/revision, never
  secret form controls; preview responses are metadata-only, write nothing,
  are owner-authenticated and CSRF-protected with generic failures, and make
  no outbound connections.
"""

from __future__ import annotations

import asyncio
import html as html_lib
import json
import re
import socket
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import httpx2
import pytest
from fastapi.testclient import TestClient
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from password_hub import Vault
from password_hub.app import create_full_app
from password_hub.grants import SCOPES
from password_hub.hub_state import AppConfig

AUTH_IP = "10.0.0.5"
CSRF = "X-CSRF-Token"
CANARY = "SYNTH_PREVIEW_CANARY_VALUE_7c6b5a4d"
USAGE_NOTE = "SYNTH_PREVIEW_USAGE_NOTE_NEVER_IN_FRAGMENT_4d3c2b"
OWNER_ONLY_TYPES = {"website_login", "recovery_codes", "secure_note"}
ALL_GRANTS = ["create_entry", "update_entry_metadata", "rotate_secret", "request_retirement"]


# ---- helpers --------------------------------------------------------------


def _api_fields(secret: str = CANARY) -> list[dict[str, Any]]:
    return [
        {"label": "service", "kind": "plain", "value": "Preview service"},
        {"label": "base_url", "kind": "plain", "value": "https://api.example.test"},
        {"label": "token", "kind": "secret", "value": secret, "description": "token"},
    ]


def _website_fields(secret: str = CANARY) -> list[dict[str, Any]]:
    return [
        {"label": "url", "kind": "plain", "value": "https://site.example.test"},
        {"label": "username", "kind": "plain", "value": "owner"},
        {"label": "password", "kind": "secret", "value": secret},
    ]


def make_entry(
    vault: Vault,
    name: str,
    *,
    entry_type: str = "api_key_or_token",
    allowed_modes: set[str] | None = None,
    allowed_token_ids: list[str] | None = None,
    state: str = "active",
    usage_notes: str = USAGE_NOTE,
) -> Any:
    fields = _website_fields() if entry_type == "website_login" else _api_fields()
    return vault.create_entry(
        name=name,
        entry_type=entry_type,
        fields=fields,
        aliases=[f"{name} alias"],
        description=f"{name} description",
        usage_notes=usage_notes,
        allowed_modes=allowed_modes,
        allowed_token_ids=allowed_token_ids,
        state=state,
    )


def make_full_app(tmp_path: Path) -> tuple[Any, Vault]:
    vault, _ = Vault.create(tmp_path / "vault.db", "correct horse battery staple")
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


def tool_text(result: Any) -> str:
    return "\n".join(item.text for item in result.content if hasattr(item, "text"))


def _website_client(app: Any) -> tuple[TestClient, str]:
    client = TestClient(app, client=("127.0.0.1", 55010))
    sign_in = client.post(
        "/sign-in",
        data={"password": "correct horse battery staple"},
        follow_redirects=False,
    )
    assert sign_in.status_code == 303, sign_in.text
    csrf = client.cookies.get("gph_csrf")
    assert csrf
    return client, csrf


class _PreviewRowParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.ids: list[str] = []
        self.rows: list[dict[str, Any]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        data = {key: value for key, value in attrs}
        if data.get("id"):
            self.ids.append(str(data["id"]))
        raw = data.get("data-access-json")
        if raw:
            try:
                payload: Any = json.loads(html_lib.unescape(raw))
            except ValueError:
                payload = {"__invalid_json__": raw}
            self.rows.append(
                {
                    "tag": tag,
                    "attrs": data,
                    "payload": payload,
                }
            )


def parse_preview(html: str) -> tuple[list[str], list[dict[str, Any]]]:
    parser = _PreviewRowParser()
    parser.feed(html)
    return parser.ids, parser.rows


def token_access_segments(html: str) -> list[tuple[str, str]]:
    """Split /tokens saved-view html into (token_id, section html) pairs."""
    matches = list(re.finditer(r'id="token-access-([0-9A-Za-z-]+)"', html))
    segments: list[tuple[str, str]] = []
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(html)
        segments.append((match.group(1), html[match.end():end]))
    return segments


def rows_by(rows: list[dict[str, Any]], key: str) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for row in rows:
        value = row["attrs"].get(key)
        if value:
            out[str(value)] = row["payload"]
    return out


def test_owner_only_visibility_toggle(tmp_path: Path) -> None:
    from password_hub.errors import NotFoundError

    app, vault = make_full_app(tmp_path)
    entry = make_entry(vault, "PrivatePortal", entry_type="website_login")
    _, raw = vault.create_token("all", entry_scope="all_active")
    _, limited = vault.create_token("limited", entry_limit=[])
    client, csrf = _website_client(app)
    with client:
        for enabled in (False, True, False):
            assert not vault.agent_search(limited, entry.name)
            assert bool(vault.agent_search(raw, entry.name)) is enabled
            if enabled:
                found = vault.agent_get_entry(raw, entry.id)
                assert CANARY not in str(found.fields)
            else:
                with pytest.raises(NotFoundError):
                    vault.agent_get_entry(raw, entry.id)
            assert vault.get_entry(entry.id).name == entry.name
            form = {"csrf_token": csrf, "server_instructions": "Test instructions",
                    "link_lifetime_seconds": "60", "address_binding_enabled": "1"}
            if not enabled:
                form["show_owner_only_metadata"] = "1"
            assert client.post("/settings", data=form).is_success


def _is_owner_only(entry: Any) -> bool:
    return entry.type in OWNER_ONLY_TYPES or "owner_only" in entry.allowed_modes


def expected_new_token_preview(
    entry: Any,
    *,
    entry_scope: str,
    entry_ids: list[str],
    grants: list[str],
) -> dict[str, Any]:
    """Expected access_preview dict for a candidate token with a brand-new id."""
    entry_live = entry.state == "active"
    allows_new_token = entry.allowed_token_ids is None
    scope_allows = entry_scope == "all_active" or (
        entry_scope == "selected_only" and entry.id in entry_ids
    )
    reciprocal = allows_new_token and scope_allows
    discover = entry_live and reciprocal and not _is_owner_only(entry)
    owner_only = _is_owner_only(entry)
    grants_out: dict[str, Any] = {}
    for scope in SCOPES:
        granted = scope in grants
        if scope == "create_entry":
            grants_out[scope] = {"granted": granted, "applicable": None}
        else:
            grants_out[scope] = {
                "granted": granted,
                "applicable": bool(granted and entry_live and reciprocal and not owner_only),
            }
    return {
        "discover": discover,
        "hub": bool(discover and "hub" in entry.allowed_modes and not owner_only),
        "fetch": bool(discover and "fetch" in entry.allowed_modes and not owner_only),
        "grants": grants_out,
    }


def expected_token_preview_for_entry(
    token: Any,
    *,
    entry_id_for_scope: str,
    entry_allows_token: bool,
    entry_live: bool,
    modes: set[str],
    owner_only_entry: bool,
) -> dict[str, Any]:
    token_live = token.revoked_at is None
    scope_allows = token.entry_limit is None or entry_id_for_scope in token.entry_limit
    reciprocal = scope_allows and entry_allows_token
    discover = token_live and entry_live and reciprocal and not owner_only_entry
    grants_out: dict[str, Any] = {}
    for scope in SCOPES:
        granted = bool(token.grants.get(scope))
        if scope == "create_entry":
            grants_out[scope] = {"granted": granted, "applicable": None}
        else:
            grants_out[scope] = {
                "granted": granted,
                "applicable": bool(
                    granted
                    and token_live
                    and entry_live
                    and reciprocal
                    and not owner_only_entry
                ),
            }
    return {
        "discover": discover,
        "hub": bool(discover and "hub" in modes and not owner_only_entry),
        "fetch": bool(discover and "fetch" in modes and not owner_only_entry),
        "grants": grants_out,
    }


def _post_preview(
    client: TestClient,
    path: str,
    payload: Any,
    *,
    csrf: str | None,
) -> Any:
    headers = {CSRF: csrf} if csrf is not None else {}
    return client.post(path, json=payload, headers=headers)


# ---- candidate -> saved -> actual MCP parity -----------------------------


def test_candidate_token_preview_matches_actual_saved_mcp_decisions(tmp_path: Path) -> None:
    app, vault = make_full_app(tmp_path)
    open_hub_fetch = make_entry(vault, "Preview Open HF", allowed_modes={"hub", "fetch"})
    open_fetch = make_entry(vault, "Preview Fetch Only", allowed_modes={"fetch"})
    owner_mode = make_entry(vault, "Preview Owner Mode", allowed_modes={"owner_only"})
    owner_type = make_entry(vault, "Preview Website", entry_type="website_login")
    retired = make_entry(
        vault, "Preview Retired", allowed_modes={"hub", "fetch"}, state="retired"
    )
    explicit_none = make_entry(
        vault, "Preview Explicit None", allowed_modes={"hub", "fetch"}, allowed_token_ids=[]
    )
    other_token, _ = vault.create_token("preview-existing", entry_scope="all_active")
    explicit_list = make_entry(
        vault,
        "Preview Explicit List",
        allowed_modes={"hub", "fetch"},
        allowed_token_ids=[other_token.id],
    )
    entries = [
        open_hub_fetch,
        open_fetch,
        owner_mode,
        owner_type,
        retired,
        explicit_none,
        explicit_list,
    ]

    client, csrf = _website_client(app)
    try:
        candidate_scope = "selected_only"
        candidate_ids = [open_hub_fetch.id, open_fetch.id, owner_mode.id, owner_type.id]
        candidate_grants = list(ALL_GRANTS)
        response = _post_preview(
            client,
            "/tokens/preview-access",
            {
                "entry_scope": candidate_scope,
                "entry_ids": candidate_ids,
                "grants": candidate_grants,
            },
            csrf=csrf,
        )
        assert response.status_code == 200, response.text
        assert response.headers.get("cache-control") == "no-store"
        ids, raw_rows = parse_preview(response.text)
        assert raw_rows, "preview fragment carries no data-access-json rows"
        rows = rows_by(raw_rows, "data-entry-id")
        assert set(rows) == {e.id for e in entries}
        for entry in entries:
            expected = expected_new_token_preview(
                entry,
                entry_scope=candidate_scope,
                entry_ids=candidate_ids,
                grants=candidate_grants,
            )
            assert rows[entry.id] == expected, entry.name
        assert CANARY not in response.text
    finally:
        client.close()

    # Save the same candidate and prove every preview decision against a real
    # Streamable HTTP MCP session (metadata, use and maintenance tools).
    saved_token, saved_raw = vault.create_token(
        "preview-saved",
        entry_scope=candidate_scope,
        entry_limit=candidate_ids,
        grants=candidate_grants,
    )

    async def scenario() -> None:
        async with running(app), mcp_session(app, saved_raw) as mcp:
            # Metadata: search/get_entry match the preview discover flag.
            search_result = await mcp.call_tool("search", {"query": ""})
            assert not search_result.is_error, tool_text(search_result)
            visible = json.loads(tool_text(search_result))["results"]
            visible_ids = {item["id"] for item in visible}
            expected_visible = {
                e.id for e in entries if expected_new_token_preview(
                    e,
                    entry_scope=candidate_scope,
                    entry_ids=candidate_ids,
                    grants=candidate_grants,
                )["discover"]
            }
            assert visible_ids == expected_visible

            for entry in entries:
                expected = expected_new_token_preview(
                    entry,
                    entry_scope=candidate_scope,
                    entry_ids=candidate_ids,
                    grants=candidate_grants,
                )
                got = await mcp.call_tool("get_entry", {"entry": entry.id})
                if expected["discover"]:
                    assert not got.is_error, (entry.name, tool_text(got))
                    assert CANARY not in tool_text(got)
                else:
                    assert got.is_error
                    text = tool_text(got)
                    assert "NOT_FOUND" in text
                    assert entry.name not in text

                # Use: use_secret succeeds only when fetch eligibility is true.
                field_label = "password" if entry.type == "website_login" else "token"
                use = await mcp.call_tool(
                    "use_secret",
                    {"entry": entry.id, "field": field_label, "shell": "bash"},
                )
                if expected["fetch"]:
                    assert not use.is_error, (entry.name, tool_text(use))
                    assert CANARY not in tool_text(use)
                else:
                    assert use.is_error, entry.name
                    assert CANARY not in tool_text(use)

                # Maintenance decisions use the same authoritative policy.
                # rotate/request_retirement are checked before the metadata
                # update because a successful metadata update bumps revision.
                rotate = await mcp.call_tool(
                    "rotate_secret",
                    {
                        "entry": entry.id,
                        "field": field_label,
                        "expected_revision": entry.revision,
                    },
                )
                rotate_applicable = expected["grants"]["rotate_secret"]["applicable"]
                assert rotate.is_error is (not rotate_applicable), entry.name
                if rotate.is_error:
                    assert "wrong revision" not in tool_text(rotate)
                assert CANARY not in tool_text(rotate)
                retirement = await mcp.call_tool(
                    "request_retirement", {"entry": entry.id, "reason": "preview parity"}
                )
                retire_applicable = expected["grants"]["request_retirement"]["applicable"]
                assert retirement.is_error is (not retire_applicable), entry.name
                if retirement.is_error:
                    assert "wrong revision" not in tool_text(retirement)
                assert CANARY not in tool_text(retirement)

                update = await mcp.call_tool(
                    "update_entry_metadata",
                    {
                        "entry": entry.id,
                        "metadata": {"description": "x"},
                        "expected_revision": entry.revision,
                    },
                )
                applicable = expected["grants"]["update_entry_metadata"]["applicable"]
                if applicable:
                    assert not update.is_error, (entry.name, tool_text(update))
                else:
                    assert update.is_error, entry.name
                    update_text = tool_text(update)
                    assert "wrong revision" not in update_text
                    assert "current revision" not in update_text
                    assert CANARY not in update_text

            # create_entry is shown as granted independently of entry scope and
            # its tool remains callable without a target entry.
            created_deposit = await mcp.call_tool(
                "create_entry",
                {
                    "entry_type": "api_key_or_token",
                    "metadata": {"name": "Preview Created Entry"},
                    "fields": ["service", "base_url", "token"],
                },
            )
            assert not created_deposit.is_error, tool_text(created_deposit)
            assert CANARY not in tool_text(created_deposit)

    asyncio.run(scenario())
    assert saved_token.id


def test_entry_direction_candidate_preview_matches_mcp_after_save(tmp_path: Path) -> None:
    app, vault = make_full_app(tmp_path)
    entry = make_entry(vault, "Preview Entry Direction", allowed_modes={"hub", "fetch"})
    all_token, all_raw = vault.create_token(
        "preview-all", entry_scope="all_active", grants=["update_entry_metadata"]
    )
    selected_token, selected_raw = vault.create_token(
        "preview-selected", entry_limit=[entry.id], grants=["update_entry_metadata"]
    )
    other_token, other_raw = vault.create_token(
        "preview-other",
        entry_limit=[vault.create_entry(
            name="Preview Other Entry",
            entry_type="api_key_or_token",
            fields=_api_fields(),
            allowed_modes={"hub"},
        ).id],
    )
    revoked_token, _ = vault.create_token(
        "preview-revoked", entry_limit=[entry.id], grants=["update_entry_metadata"]
    )
    vault.revoke_token(revoked_token.id)

    client, csrf = _website_client(app)
    try:
        # Candidate edit: restrict the entry to selected_token only, owner_only off.
        response = _post_preview(
            client,
            "/entries/preview-access",
            {
                "token_scope": "selected_only",
                "token_ids": [selected_token.id],
                "modes": ["hub", "fetch"],
                "entry_id": entry.id,
                "expected_revision": entry.revision,
            },
            csrf=csrf,
        )
        assert response.status_code == 200, response.text
        assert response.headers.get("cache-control") == "no-store"
        ids, raw_rows = parse_preview(response.text)
        assert raw_rows, "entry preview fragment carries no data-access-json rows"
        rows = rows_by(raw_rows, "data-token-id")
        tokens = vault.list_tokens()
        assert set(rows) == {token.id for token in tokens}
        for token in tokens:
            expected = expected_token_preview_for_entry(
                token,
                entry_id_for_scope=entry.id,
                entry_allows_token=token.id == selected_token.id,
                entry_live=True,
                modes={"hub", "fetch"},
                owner_only_entry=False,
            )
            assert rows[token.id] == expected, token.name
        assert CANARY not in response.text

        # Candidate create (new entry has no id yet): only all_active tokens can
        # cover it; selected_only tokens cannot match a nonexistent id.
        create_response = _post_preview(
            client,
            "/entries/preview-access",
            {
                "token_scope": "selected_only",
                "token_ids": [selected_token.id, revoked_token.id],
                "modes": ["hub"],
                "entry_type": "api_key_or_token",
            },
            csrf=csrf,
        )
        assert create_response.status_code == 200, create_response.text
        _ids, create_rows = parse_preview(create_response.text)
        create_map = rows_by(create_rows, "data-token-id")
        assert set(create_map) == {token.id for token in tokens}
        for token in tokens:
            expected = expected_token_preview_for_entry(
                token,
                entry_id_for_scope="00000000-0000-4000-8000-000000000000",
                entry_allows_token=token.id in {selected_token.id, revoked_token.id},
                entry_live=True,
                modes={"hub"},
                owner_only_entry=False,
            )
            assert create_map[token.id] == expected, token.name

        # Explicit all_active on create warns that future tokens/entries are
        # included, and owner-only types stay owner-only regardless of modes.
        broad_create = _post_preview(
            client,
            "/entries/preview-access",
            {
                "token_scope": "all_active",
                "modes": ["hub"],
                "entry_type": "api_key_or_token",
            },
            csrf=csrf,
        )
        assert broad_create.status_code == 200, broad_create.text
        assert re.search(r"future|later", broad_create.text, re.IGNORECASE)
        broad_rows = rows_by(parse_preview(broad_create.text)[1], "data-token-id")
        for token in tokens:
            expected = expected_token_preview_for_entry(
                token,
                entry_id_for_scope="00000000-0000-4000-8000-000000000000",
                entry_allows_token=True,
                entry_live=True,
                modes={"hub"},
                owner_only_entry=False,
            )
            assert broad_rows[token.id] == expected, token.name
    finally:
        client.close()

    # Apply the previewed edit exactly and prove the actual MCP decisions match.
    edited = vault.update_entry(
        entry.id,
        expected_revision=entry.revision,
        allowed_modes={"hub", "fetch"},
        allowed_token_ids=[selected_token.id],
    )
    assert edited.revision == entry.revision + 1

    async def scenario() -> None:
        async with running(app):
            for token, raw, expected_discover in (
                (all_token, all_raw, False),
                (selected_token, selected_raw, True),
                (other_token, other_raw, False),
            ):
                async with mcp_session(app, raw) as mcp:
                    got = await mcp.call_tool("get_entry", {"entry": entry.id})
                    assert got.is_error is (not expected_discover), token.name
                    update = await mcp.call_tool(
                        "update_entry_metadata",
                        {
                            "entry": entry.id,
                            "metadata": {"description": "applied"},
                            "expected_revision": edited.revision,
                        },
                    )
                    assert update.is_error is (not expected_discover), token.name
                    if update.is_error:
                        text = tool_text(update)
                        assert "wrong revision" not in text
                        assert "current revision" not in text

    asyncio.run(scenario())
    assert all_token.id and other_token.id


# ---- preview validation, conflict wording and broad warning --------------


def test_preview_validation_fails_closed_and_revision_conflict_is_exact(
    tmp_path: Path,
) -> None:
    app, vault = make_full_app(tmp_path)
    entry = make_entry(vault, "Preview Validation", allowed_modes={"hub", "fetch"})
    token, _raw = vault.create_token("preview-validation", entry_scope="all_active")
    client, csrf = _website_client(app)
    try:
        valid_token_payload = {"entry_scope": "selected_only", "entry_ids": [], "grants": []}
        ok = _post_preview(client, "/tokens/preview-access", valid_token_payload, csrf=csrf)
        assert ok.status_code == 200, ok.text

        malformed_token_payloads: list[Any] = [
            {"entry_scope": "all", "entry_ids": []},
            {"entry_scope": "all_active", "entry_ids": [entry.id]},
            {"entry_scope": "selected_only", "entry_ids": "not-a-list"},
            {"entry_scope": "selected_only", "entry_ids": [123]},
            {"entry_scope": "selected_only", "grants": ["create_entry", "create_entry"]},
            {"entry_scope": "selected_only", "grants": ["unknown_scope"]},
            {"entry_scope": "selected_only", "grants": "create_entry"},
            ["not", "an", "object"],
        ]
        for payload in malformed_token_payloads:
            bad = _post_preview(client, "/tokens/preview-access", payload, csrf=csrf)
            assert bad.status_code == 400, (payload, bad.status_code, bad.text)
            assert CANARY not in bad.text
            assert bad.headers.get("cache-control") == "no-store"
            body = bad.json()
            assert body["error"]["code"] == "VALIDATION_ERROR"

        valid_entry_payload = {
            "token_scope": "selected_only",
            "token_ids": [],
            "modes": ["hub"],
            "entry_type": "api_key_or_token",
        }
        ok_entry = _post_preview(
            client, "/entries/preview-access", valid_entry_payload, csrf=csrf
        )
        assert ok_entry.status_code == 200, ok_entry.text

        malformed_entry_payloads: list[Any] = [
            {"token_scope": "bogus", "modes": ["hub"], "entry_type": "api_key_or_token"},
            {
                "token_scope": "all_active",
                "token_ids": [token.id],
                "modes": ["hub"],
                "entry_type": "api_key_or_token",
            },
            {
                "token_scope": "selected_only",
                "token_ids": "not-a-list",
                "modes": ["hub"],
                "entry_type": "api_key_or_token",
            },
            {
                "token_scope": "selected_only",
                "token_ids": [],
                "modes": [],
                "entry_type": "api_key_or_token",
            },
            {
                "token_scope": "selected_only",
                "token_ids": [],
                "modes": ["hub", "owner_only"],
                "entry_type": "api_key_or_token",
            },
            {
                "token_scope": "selected_only",
                "token_ids": [],
                "modes": ["bogus"],
                "entry_type": "api_key_or_token",
            },
            {"token_scope": "selected_only", "token_ids": [], "modes": "hub",
             "entry_type": "api_key_or_token"},
            {"token_scope": "selected_only", "token_ids": [], "modes": ["hub"]},
            {
                "token_scope": "selected_only",
                "token_ids": [],
                "modes": ["hub"],
                "entry_type": "website_login",
            },
            {
                "token_scope": "selected_only",
                "token_ids": [],
                "modes": ["hub"],
                "entry_id": entry.id,
            },
        ]
        for payload in malformed_entry_payloads:
            bad = _post_preview(client, "/entries/preview-access", payload, csrf=csrf)
            assert bad.status_code == 400, (payload, bad.status_code, bad.text)
            assert CANARY not in bad.text
            assert bad.headers.get("cache-control") == "no-store"
            body = bad.json()
            assert body["error"]["code"] in {"VALIDATION_ERROR", "UNKNOWN_TYPE"}

        # Edit preview requires a valid current revision and reports the exact
        # server-read current revision on an actual conflict.
        invalid_revision = _post_preview(
            client,
            "/entries/preview-access",
            {
                "token_scope": "selected_only",
                "token_ids": [],
                "modes": ["hub"],
                "entry_id": entry.id,
                "expected_revision": "not-a-number",
            },
            csrf=csrf,
        )
        assert invalid_revision.status_code == 400
        bumped = vault.update_entry(
            entry.id, expected_revision=entry.revision, description="bumped revision"
        )
        stale_preview = _post_preview(
            client,
            "/entries/preview-access",
            {
                "token_scope": "selected_only",
                "token_ids": [],
                "modes": ["hub"],
                "entry_id": entry.id,
                "expected_revision": entry.revision,
            },
            csrf=csrf,
        )
        assert stale_preview.status_code == 409, stale_preview.text
        body = stale_preview.json()
        assert body["error"]["code"] == "CONFLICT"
        assert body["error"]["message"] == (
            f"wrong revision: the current revision is {bumped.revision}"
        )
        details = body["error"].get("details") or {}
        if "actual" in details:
            assert details["actual"] == bumped.revision
        unknown_entry = _post_preview(
            client,
            "/entries/preview-access",
            {
                "token_scope": "selected_only",
                "token_ids": [],
                "modes": ["hub"],
                "entry_id": "00000000-0000-4000-8000-000000000000",
                "expected_revision": 1,
            },
            csrf=csrf,
        )
        assert unknown_entry.status_code == 404

        # Revoked and owner-only entries/tokens are evaluated with states.
        revoked_token, _ = vault.create_token("preview-revoked", entry_scope="all_active")
        vault.revoke_token(revoked_token.id)
        retired_entry = make_entry(
            vault, "Preview Retired Validation", allowed_modes={"hub"}, state="retired"
        )
        owner_entry = make_entry(
            vault, "Preview Owner Validation", allowed_modes={"owner_only"}
        )
        retired_preview = _post_preview(
            client,
            "/entries/preview-access",
            {
                "token_scope": "all_active",
                "modes": ["hub"],
                "entry_id": retired_entry.id,
                "expected_revision": retired_entry.revision,
            },
            csrf=csrf,
        )
        assert retired_preview.status_code == 200, retired_preview.text
        retired_rows = rows_by(
            parse_preview(retired_preview.text)[1], "data-token-id"
        )
        assert set(retired_rows) == {t.id for t in vault.list_tokens()}
        for payload in retired_rows.values():
            assert payload["discover"] is False
            assert payload["hub"] is False
            assert payload["fetch"] is False
            assert payload["grants"]["update_entry_metadata"]["applicable"] is False

        owner_preview = _post_preview(
            client,
            "/entries/preview-access",
            {
                "token_scope": "all_active",
                "modes": ["owner_only"],
                "entry_id": owner_entry.id,
                "expected_revision": owner_entry.revision,
            },
            csrf=csrf,
        )
        assert owner_preview.status_code == 200, owner_preview.text
        owner_rows = rows_by(parse_preview(owner_preview.text)[1], "data-token-id")
        for token_id, payload in owner_rows.items():
            token_obj = vault.get_token(token_id)
            expected = expected_token_preview_for_entry(
                token_obj,
                entry_id_for_scope=owner_entry.id,
                entry_allows_token=True,
                entry_live=True,
                modes={"owner_only"},
                owner_only_entry=True,
            )
            assert payload == expected

        # Candidate token preview with all_active warns about future expansion;
        # explicit selected_only does not.
        selected_preview = _post_preview(
            client,
            "/tokens/preview-access",
            {"entry_scope": "selected_only", "entry_ids": [], "grants": ["create_entry"]},
            csrf=csrf,
        )
        assert selected_preview.status_code == 200
        assert not re.search(r"future|later", selected_preview.text, re.IGNORECASE)
        selected_rows = rows_by(parse_preview(selected_preview.text)[1], "data-entry-id")
        for payload in selected_rows.values():
            assert payload["grants"]["create_entry"] == {"granted": True, "applicable": None}
            assert payload["discover"] is False
        broad_preview = _post_preview(
            client,
            "/tokens/preview-access",
            {"entry_scope": "all_active", "grants": ["create_entry"]},
            csrf=csrf,
        )
        assert broad_preview.status_code == 200
        assert re.search(r"future|later", broad_preview.text, re.IGNORECASE)
    finally:
        client.close()


# ---- preview security: auth/CSRF/no-store/no secret/no writes/no outbound -


def test_preview_security_metadata_only_no_writes_auth_csrf_no_outbound(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    app, vault = make_full_app(tmp_path)
    hostile_name = "Preview <script>alert(1)</script> & Co"
    make_entry(vault, hostile_name, allowed_modes={"hub", "fetch"})
    owner_token, owner_raw = vault.create_token(
        "preview-security", entry_scope="all_active", grants=["update_entry_metadata"]
    )
    token_hash = owner_token.token_hash
    client, csrf = _website_client(app)

    observed: list[str] = []
    real_connect = socket.socket.connect
    real_create = socket.create_connection

    def spy_connect(self: socket.socket, address: Any) -> Any:
        observed.append(f"socket.connect:{address!r}")
        return real_connect(self, address)

    def spy_create(address: Any, *args: Any, **kwargs: Any) -> Any:
        observed.append(f"create_connection:{address!r}")
        return real_create(address, *args, **kwargs)

    def state_snapshot() -> dict[str, Any]:
        dump = vault._require_unlocked().dump_tables()
        # owner_sessions.last_seen_at is normal request session upkeep, not
        # preview persistence; every other table must stay byte-identical.
        return {name: rows for name, rows in dump.items() if name != "owner_sessions"}

    try:
        monkeypatch.setattr(socket.socket, "connect", spy_connect)
        monkeypatch.setattr(socket, "create_connection", spy_create)
        # Warm up the authenticated pages so any lazy defaults are seeded before
        # the no-write snapshot.
        assert client.get("/tokens").status_code == 200
        assert client.get("/entries").status_code == 200
        before = state_snapshot()

        token_preview = _post_preview(
            client,
            "/tokens/preview-access",
            {"entry_scope": "all_active", "grants": ALL_GRANTS},
            csrf=csrf,
        )
        assert token_preview.status_code == 200, token_preview.text
        assert token_preview.headers.get("cache-control") == "no-store"
        entry_preview = _post_preview(
            client,
            "/entries/preview-access",
            {
                "token_scope": "all_active",
                "modes": ["hub", "fetch"],
                "entry_type": "api_key_or_token",
            },
            csrf=csrf,
        )
        assert entry_preview.status_code == 200, entry_preview.text
        assert entry_preview.headers.get("cache-control") == "no-store"

        for response in (token_preview, entry_preview):
            html = response.text
            assert CANARY not in html
            assert USAGE_NOTE not in html
            assert "https://api.example.test" not in html
            assert token_hash not in html
            assert owner_raw not in html
            assert owner_raw not in json.dumps(dict(response.headers))
        # Extra unknown keys (even secret-looking ones) are never echoed and
        # never persisted; the browser test proves the UI does not send them.
        for path, payload in (
            (
                "/tokens/preview-access",
                {
                    "entry_scope": "selected_only",
                    "entry_ids": [],
                    "grants": [],
                    "secret_value": CANARY,
                },
            ),
            (
                "/entries/preview-access",
                {
                    "token_scope": "selected_only",
                    "token_ids": [],
                    "modes": ["hub"],
                    "entry_type": "api_key_or_token",
                    "secret_value": CANARY,
                    "fields": [{"label": "token", "value": CANARY}],
                },
            ),
        ):
            extra = _post_preview(client, path, payload, csrf=csrf)
            assert extra.status_code in {200, 400}
            assert CANARY not in extra.text
            assert USAGE_NOTE not in extra.text

        # Hostile entry name is HTML-escaped display metadata.
        assert "&lt;script&gt;" in token_preview.text
        assert "<script>alert(1)</script>" not in token_preview.text
        assert "<script>alert" not in entry_preview.text

        after = state_snapshot()
        assert after == before
        assert observed == [], f"preview opened unexpected outbound sockets: {observed!r}"

        # Authentication failures are generic and leak no metadata.
        anonymous = TestClient(app, client=("127.0.0.1", 55011))
        try:
            anon_response = _post_preview(
                anonymous,
                "/tokens/preview-access",
                {"entry_scope": "all_active", "grants": ALL_GRANTS},
                csrf=None,
            )
            assert anon_response.status_code in {401, 403}
            assert anon_response.headers.get("cache-control") == "no-store"
            body_text = anon_response.text
            assert CANARY not in body_text
            assert USAGE_NOTE not in body_text
            assert hostile_name not in body_text
            assert owner_token.name not in body_text
            anon_code = anon_response.json()["error"]["code"]
            assert anon_code in {"AUTH_FAILED", "CSRF_FAILED", "FORBIDDEN"}
            anon_entry = _post_preview(
                anonymous,
                "/entries/preview-access",
                {
                    "token_scope": "all_active",
                    "modes": ["hub"],
                    "entry_type": "api_key_or_token",
                },
                csrf=None,
            )
            assert anon_entry.status_code in {401, 403}
            assert USAGE_NOTE not in anon_entry.text
        finally:
            anonymous.close()

        # Session without / with wrong CSRF gets a generic failure and no data.
        no_csrf = client.post(
            "/tokens/preview-access",
            json={"entry_scope": "all_active", "grants": ALL_GRANTS},
        )
        assert no_csrf.status_code in {400, 403}
        assert no_csrf.json()["error"]["code"] == "CSRF_FAILED"
        assert USAGE_NOTE not in no_csrf.text
        assert hostile_name not in no_csrf.text
        wrong_csrf = _post_preview(
            client,
            "/entries/preview-access",
            {
                "token_scope": "all_active",
                "modes": ["hub"],
                "entry_type": "api_key_or_token",
            },
            csrf="not-the-csrf-token",
        )
        assert wrong_csrf.status_code in {400, 403}
        assert wrong_csrf.json()["error"]["code"] == "CSRF_FAILED"
        assert USAGE_NOTE not in wrong_csrf.text
        assert observed == []
    finally:
        client.close()


# ---- saved views + browser preview request hygiene -----------------------


class _LifespanServerThread:
    def __init__(self, app: Any, sock: socket.socket):
        import threading

        import uvicorn

        self.thread = threading.Thread(target=self._run, daemon=True)
        self.server = uvicorn.Server(
            uvicorn.Config(app, log_level="warning", access_log=False, lifespan="on")
        )
        self.sock = sock

    def _run(self) -> None:
        self.server.run(sockets=[self.sock])

    def start(self) -> None:
        self.thread.start()

    def stop(self) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=10)


@pytest.fixture()
def live_preview_site(tmp_path: Path) -> Any:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(128)
    port = sock.getsockname()[1]
    config = AppConfig(
        db_path=tmp_path / "vault.db",
        secure_cookies=False,
        login_per_ip_per_minute=0,
    )
    app = create_full_app(config=config)
    server = _LifespanServerThread(app, sock)
    server.start()
    try:
        yield f"http://127.0.0.1:{port}", app
    finally:
        server.stop()
        sock.close()


def _browser() -> Any:
    from playwright.sync_api import sync_playwright

    playwright = sync_playwright().start()
    try:
        browser = playwright.chromium.launch(headless=True)
    except Exception:
        browser = playwright.chromium.launch(
            headless=True, executable_path="/usr/bin/google-chrome"
        )
    return playwright, browser


def _browser_setup_and_sign_in(page: Any, base: str) -> None:
    page.goto(base + "/setup")
    page.fill("#password", "correct horse battery staple")
    page.check("input[name='confirm_recovery_key_stored']")
    page.click("button[type='submit']")
    page.click("text=Continue to sign in")
    page.fill("#password", "correct horse battery staple")
    page.click("button[type='submit']")
    page.wait_for_url("**/entries")


def test_saved_views_match_mcp_and_browser_preview_sends_no_secret_controls(
    live_preview_site: Any,
) -> None:
    base, app = live_preview_site
    playwright, browser = _browser()
    try:
        context = browser.new_context(viewport={"width": 1280, "height": 900})
        page = context.new_page()
        _browser_setup_and_sign_in(page, base)
        vault = app.state.hub.vault
        open_entry = make_entry(vault, "Saved Open Entry", allowed_modes={"hub", "fetch"})
        saved_token, saved_raw = vault.create_token(
            "saved-preview-token", entry_scope="all_active", grants=["update_entry_metadata"]
        )
        restricted_token, _restricted_raw = vault.create_token(
            "restricted-preview-token", entry_limit=[open_entry.id]
        )
        retired_entry = make_entry(
            vault, "Saved Retired Entry", allowed_modes={"hub"}, state="retired"
        )

        # Saved token->entries view on /tokens has data rows matching actual MCP.
        page.goto(base + "/tokens")
        page.wait_for_load_state("load")
        tokens_html = page.content()
        saved_pairs: dict[tuple[str, str], dict[str, Any]] = {}
        token_ids: list[str] = []
        for token_id, segment in token_access_segments(tokens_html):
            token_ids.append(token_id)
            _seg_ids, token_rows = parse_preview(segment)
            for row in token_rows:
                entry_id = row["attrs"].get("data-entry-id")
                if entry_id:
                    saved_pairs[(token_id, entry_id)] = row["payload"]
        assert any(token_id == saved_token.id for token_id, _ in saved_pairs), token_ids
        for active_entry in (open_entry, retired_entry):
            payload = saved_pairs[(saved_token.id, active_entry.id)]
            expected = expected_token_preview_for_entry(
                saved_token,
                entry_id_for_scope=active_entry.id,
                entry_allows_token=True,
                entry_live=active_entry.state == "active",
                modes=set(active_entry.allowed_modes),
                owner_only_entry=False,
            )
            assert payload == expected
            restricted_payload = saved_pairs[(restricted_token.id, active_entry.id)]
            restricted_expected = expected_token_preview_for_entry(
                restricted_token,
                entry_id_for_scope=active_entry.id,
                entry_allows_token=True,
                entry_live=active_entry.state == "active",
                modes=set(active_entry.allowed_modes),
                owner_only_entry=False,
            )
            assert restricted_payload == restricted_expected

        # Saved entry->tokens view on the entry detail page matches actual MCP.
        page.goto(base + f"/entries/{open_entry.id}")
        page.wait_for_load_state("load")
        entry_html = page.content()
        _ids, entry_rows = parse_preview(entry_html)
        entry_pairs = {
            row["attrs"].get("data-token-id"): row["payload"]
            for row in entry_rows
            if row["attrs"].get("data-token-id")
        }
        assert saved_token.id in entry_pairs
        assert restricted_token.id in entry_pairs
        assert entry_pairs[saved_token.id] == expected_token_preview_for_entry(
            saved_token,
            entry_id_for_scope=open_entry.id,
            entry_allows_token=True,
            entry_live=True,
            modes=set(open_entry.allowed_modes),
            owner_only_entry=False,
        )
        assert entry_pairs[restricted_token.id] == expected_token_preview_for_entry(
            restricted_token,
            entry_id_for_scope=open_entry.id,
            entry_allows_token=True,
            entry_live=True,
            modes=set(open_entry.allowed_modes),
            owner_only_entry=False,
        )

        # Browser entry-create preview: request carries only allowed fields and
        # never the secret typed into the entry form; browser storage stays clean.
        page.goto(base + "/entries/new")
        page.wait_for_load_state("load")
        page.select_option("#entry_type", "api_key_or_token")
        page.fill("[name='field__api_key_or_token__service']", "Browser preview")
        page.fill("[name='field__api_key_or_token__base_url']", "https://api.example.test")
        page.fill("[name='field__api_key_or_token__token']", CANARY)
        page.fill("#name", "Browser Preview Entry")
        scope_section = page.locator("#disc-entry-access")
        if scope_section.get_attribute("open") is None:
            scope_section.locator("summary").click()
        page.check(f"input[name='allowed_token_ids'][value='{saved_token.id}']")
        page.check("input[name='token_scope'][value='all_active']")
        captured_preview: list[dict[str, Any]] = []

        def capture(route: Any) -> None:
            request = route.request
            if request.method == "POST":
                payload = request.post_data_json
                if isinstance(payload, dict):
                    captured_preview.append(payload)
            route.continue_()

        page.route("**/entries/preview-access", capture)
        trigger = page.locator("[data-preview-access]")
        assert trigger.count() >= 1, "no entry preview trigger found"
        trigger.first.click()
        page.wait_for_function(
            "() => { const el = document.querySelector('#access-preview-result'); "
            "if (!el) return false; const text = el.innerText.trim(); "
            "return text.length > 0 && !text.startsWith('Checking'); }",
            timeout=10000,
        )
        assert captured_preview, "browser did not call /entries/preview-access"
        allowed_entry_keys = {
            "token_scope",
            "token_ids",
            "modes",
            "entry_type",
            "entry_id",
            "expected_revision",
        }
        for payload in captured_preview:
            assert set(payload) <= allowed_entry_keys, payload
            assert CANARY not in json.dumps(payload)
            assert payload["token_scope"] == "all_active"
            assert payload["token_ids"] == []
        preview_text = page.locator("#access-preview-result").inner_text()
        assert CANARY not in preview_text
        assert re.search(r"future|later", preview_text, re.IGNORECASE)
        storage = page.evaluate("() => Object.keys(localStorage)")
        assert all(
            key == "gph-disclosures" or key.startswith("gph-disclosures") for key in storage
        ), storage
        assert CANARY not in page.evaluate("() => JSON.stringify(localStorage)")
        assert CANARY not in page.content()
        page.check("input[name='token_scope'][value='selected_only']")
        assert page.locator("#access-preview-result").is_hidden()
        page.check("input[name='token_scope'][value='all_active']")
        with page.expect_response(
            lambda response: response.url == base + "/entries"
            and response.request.method == "POST"
        ) as entry_save:
            page.get_by_role("button", name="Create entry", exact=True).click()
        assert entry_save.value.status == 303
        assert vault.get_entry_by_name("Browser Preview Entry").allowed_token_ids is None

        # Browser token page candidate preview: request carries scope/ids/grants
        # only, and saved rows remain visible without secrets or raw tokens.
        page.goto(base + "/tokens")
        page.wait_for_load_state("load")
        token_captured: list[dict[str, Any]] = []

        def capture_token(route: Any) -> None:
            request = route.request
            if request.method == "POST":
                payload = request.post_data_json
                if isinstance(payload, dict):
                    token_captured.append(payload)
            route.continue_()

        page.route("**/tokens/preview-access", capture_token)
        draft_token_name = "browser-preview-token"
        page.click("[data-choose=create]")
        page.click('[data-client="OpenCode"]')
        page.fill("#token-name", draft_token_name)
        scope_section = page.locator("#disc-token-scope")
        if scope_section.get_attribute("open") is None:
            scope_section.locator("summary").click()
        page.check(f"input[name='entry_limit'][value='{open_entry.id}']")
        page.check("input[name='entry_scope'][value='all_active']")
        token_trigger = page.locator("[data-preview-access]")
        assert token_trigger.count() >= 1, "no token preview trigger found"
        token_trigger.first.click()
        page.wait_for_function(
            "() => { const el = document.querySelector('#access-preview-result'); "
            "if (!el) return false; const text = el.innerText.trim(); "
            "return text.length > 0 && !text.startsWith('Checking'); }",
            timeout=10000,
        )
        assert token_captured, "browser did not call /tokens/preview-access"
        allowed_token_keys = {"entry_scope", "entry_ids", "grants"}
        for payload in token_captured:
            assert set(payload) <= allowed_token_keys, payload
            assert saved_raw not in json.dumps(payload)
            assert CANARY not in json.dumps(payload)
            assert payload["entry_scope"] == "all_active"
            assert payload["entry_ids"] == []
        assert page.locator("#access-preview-result .access-matrix").is_visible()
        page_html = page.content()
        assert CANARY not in page_html
        assert saved_raw not in page_html
        page.check("input[name='entry_scope'][value='selected_only']")
        assert page.locator("#access-preview-result").is_hidden()
        page.check("input[name='entry_scope'][value='all_active']")
        page.get_by_role("button", name="Create token", exact=True).click()
        page.locator("#raw-agent-token").wait_for()
        created = next(token for token in vault.list_tokens() if token.name == draft_token_name)
        assert created.entry_limit is None
        context.close()
    finally:
        browser.close()
        playwright.stop()
    assert app and retired_entry.id
