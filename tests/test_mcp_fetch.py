from __future__ import annotations

import asyncio
import json
import re
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from password_hub.app import create_full_app
from password_hub.hub_state import AppConfig
from password_hub.models import Entry
from password_hub.vault import Vault

PASSWORD = "correct horse battery staple"
CANARY = "SYNTH_CANARY_SECRET_VALUE_9f8e7d6c5b4a"
NEW_SECRET = "SYNTH_ROTATED_SECRET_VALUE_001122334455"
AUTH_IP = "10.0.0.5"
OTHER_IP = "10.0.0.9"
CSRF = "X-CSRF-Token"


def make_entry(
    vault: Vault,
    name: str = "EXAMPLE_API",
    *,
    secret: str = CANARY,
    allowed_modes: set[str] | None = None,
    allowed_token_ids: list[str] | None = None,
) -> Entry:
    return vault.create_entry(
        name=name,
        entry_type="api_key_or_token",
        fields=[
            {"label": "service", "kind": "plain", "value": "Example API"},
            {"label": "base_url", "kind": "plain", "value": "https://api.example.test"},
            {
                "label": "token",
                "kind": "secret",
                "value": secret,
                "description": "The token that says web login",
            },
        ],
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
    async with httpx2.AsyncClient(
        transport=transport, base_url="http://hub", headers=headers
    ) as http_client, Client(
        streamable_http_client("http://hub/mcp", http_client=http_client)
    ) as client:
        yield client


def raw_client(
    app: Any, *, ip: str = AUTH_IP, headers: dict[str, str] | None = None
) -> httpx2.AsyncClient:
    transport = httpx2.ASGITransport(app=app, client=(ip, 5000))
    return httpx2.AsyncClient(
        transport=transport, base_url="http://hub", headers=headers or {}
    )


def tool_text(result: Any) -> str:
    return "\n".join(item.text for item in result.content if hasattr(item, "text"))


def extract_link_token(command: str) -> str:
    match = re.search(r"https://hub/t/([A-Za-z0-9_\-]+)", command)
    assert match, command
    return match.group(1)


def test_real_mcp_client_tools_instructions_and_schemas(tmp_path: Path) -> None:
    app, vault = make_full_app(tmp_path)
    entry = make_entry(vault)
    token, raw = vault.create_token("Claude Code on example host", entry_scope="all_active")

    async def scenario() -> None:
        async with running(app):
            # Missing or invalid bearer tokens are rejected with a clear auth error.
            anonymous = raw_client(app)
            try:
                unauthenticated = await anonymous.post("/mcp", json={})
                assert unauthenticated.status_code == 401
                assert unauthenticated.json()["error"]["code"] == "TOKEN_INVALID"
            finally:
                await anonymous.aclose()
            bad = raw_client(app, headers={"Authorization": "Bearer not-a-real-token"})
            try:
                rejected = await bad.post("/mcp", json={})
                assert rejected.status_code == 401
                assert rejected.json()["error"]["code"] == "TOKEN_INVALID"
            finally:
                await bad.aclose()

            async with mcp_session(app, raw) as client:
                assert client.instructions is not None
                assert "owner's credential hub" in client.instructions
                tools = await client.list_tools()
                assert [t.name for t in tools.tools] == [
                    "search",
                    "get_entry",
                    "use_secret",
                    "run_with_secret",
                    "call_api",
                    "ssh_run",
                    "create_entry",
                    "update_entry_metadata",
                    "rotate_secret",
                    "request_retirement",
                ]
                by_name = {t.name: t for t in tools.tools}
                assert by_name["search"].input_schema["properties"].keys() == {"query"}
                assert by_name["get_entry"].input_schema["properties"].keys() == {"entry"}
                assert by_name["use_secret"].input_schema["properties"].keys() == {
                    "entry",
                    "field",
                    "shell",
                }
                run_schema = by_name["run_with_secret"].input_schema
                assert run_schema["properties"].keys() == {"entry", "command", "shell", "env"}
                assert sorted(run_schema["required"]) == ["command", "entry", "shell"]
                assert (by_name["run_with_secret"].meta or {}).get(
                    "contract_version"
                ) == "2026-12-run-with-secret-1"

                searched = await client.call_tool("search", {"query": "example api"})
                assert not searched.is_error
                payload = json.loads(tool_text(searched))
                assert payload["results"][0]["name"] == "EXAMPLE_API"
                assert payload["results"][0]["allowed_modes"] == ["fetch", "hub"]
                assert CANARY not in tool_text(searched)

                detail = await client.call_tool("get_entry", {"entry": entry.name})
                assert not detail.is_error
                detail_payload = json.loads(tool_text(detail))
                plain = {
                    f["label"]: f["value"]
                    for f in detail_payload["fields"]
                    if f["kind"] == "plain"
                }
                assert plain == {"service": "Example API", "base_url": "https://api.example.test"}
                secret_field = next(
                    f for f in detail_payload["fields"] if f["label"] == "token"
                )
                assert secret_field["description"] == "The token that says web login"
                assert "value" not in secret_field
                assert detail_payload["usage_notes"] == "Use for DNS changes on example.test only"
                assert detail_payload["allowed_modes"] == ["fetch", "hub"]
                assert detail_payload["how_to_use"]
                assert CANARY not in tool_text(detail)

                bash = await client.call_tool(
                    "use_secret", {"entry": entry.name, "field": "token", "shell": "bash"}
                )
                assert not bash.is_error
                bash_payload = json.loads(tool_text(bash))
                assert "curl -fsS" in bash_payload["command"]
                assert "https://hub/t/" in bash_payload["command"]
                assert bash_payload["expires_at"]
                assert bash_payload["lifetime_seconds"] == 60
                assert "Never print" in bash_payload["handling_rules"]
                assert CANARY not in tool_text(bash)

                powershell = await client.call_tool(
                    "use_secret",
                    {"entry": entry.name, "field": "token", "shell": "powershell"},
                )
                assert not powershell.is_error
                ps_payload = json.loads(tool_text(powershell))
                assert "curl.exe" in ps_payload["command"]
                ps_token = extract_link_token(ps_payload["command"])

            # The issued link fetches the bare value once at the bound address.
            same_ip = raw_client(app, ip=AUTH_IP)
            try:
                response = await same_ip.get(f"/t/{ps_token}")
                assert response.status_code == 200
                assert response.text == CANARY
                assert response.headers["cache-control"] == "no-store"
                assert response.headers["content-type"].startswith("text/plain")
                second = await same_ip.get(f"/t/{ps_token}")
                assert second.status_code == 410
                assert second.text == ""
            finally:
                await same_ip.aclose()

    asyncio.run(scenario())

    # No tool result or activity record contains the canary.
    activity = vault.list_activity()
    actions = [(event.action, event.outcome) for event in activity]
    assert ("search", "ok") in actions
    assert ("get", "ok") in actions
    assert ("link_issued", "ok") in actions
    assert ("link_redeemed", "ok") in actions
    assert ("link_refused", "warning") in actions
    assert all(CANARY not in json.dumps(event.__dict__, default=str) for event in activity)
    assert token.id


def test_independent_tokens_entry_limits_revoke_and_visibility(tmp_path: Path) -> None:
    app, vault = make_full_app(tmp_path)
    entry1 = make_entry(vault, "Alpha")
    entry2 = make_entry(vault, "Beta")
    entry3 = make_entry(vault, "Gamma")
    # Token one is limited to Alpha and Beta; Alpha additionally allows only token one.
    limited, raw1 = vault.create_token(
        "station one limited", entry_limit=[entry1.id, entry2.id]
    )
    token2, raw2 = vault.create_token("station two", entry_scope="all_active")
    entry1 = vault.update_entry(
        entry1.id,
        expected_revision=entry1.revision,
        allowed_token_ids=[limited.id],
    )

    async def search_names(client: Client, query: str) -> list[str]:
        result = await client.call_tool("search", {"query": query})
        payload = json.loads(tool_text(result))
        return [row["name"] for row in payload["results"]]

    async def scenario() -> None:
        async with running(app):
            async with mcp_session(app, raw1) as client1:
                names = await search_names(client1, "")
                assert sorted(names) == ["Alpha", "Beta"]
                gamma = await client1.call_tool("get_entry", {"entry": entry3.name})
                assert gamma.is_error
                assert "NOT_FOUND" in tool_text(gamma)
                assert CANARY not in tool_text(gamma)

            async with mcp_session(app, raw2) as client2:
                names = await search_names(client2, "")
                assert sorted(names) == ["Beta", "Gamma"]
                alpha = await client2.call_tool("get_entry", {"entry": entry1.name})
                assert alpha.is_error
                assert "NOT_FOUND" in tool_text(alpha)
                # Token two can use Beta.
                use = await client2.call_tool(
                    "use_secret", {"entry": entry2.name, "field": "token", "shell": "bash"}
                )
                assert not use.is_error
                assert CANARY not in tool_text(use)

            # Revoke token one; token two keeps working.
            vault.revoke_token(limited.id)
            revoked_http = raw_client(
                app, headers={"Authorization": f"Bearer {raw1}"}
            )
            try:
                revoked_response = await revoked_http.post("/mcp", json={})
                assert revoked_response.status_code == 401
                assert revoked_response.json()["error"]["code"] == "TOKEN_INVALID"
            finally:
                await revoked_http.aclose()
            async with mcp_session(app, raw2) as client2:
                names = await search_names(client2, "")
                assert "Beta" in names

    asyncio.run(scenario())


def test_fetch_link_wrong_address_expiry_owner_only_and_retired(tmp_path: Path) -> None:
    app, vault = make_full_app(tmp_path)
    entry = make_entry(vault)
    token, raw = vault.create_token("station", entry_scope="all_active")
    owner_only = make_entry(vault, "OwnerOnly", allowed_modes={"owner_only"})
    retired = make_entry(vault, "RetiredFetch")
    retired_entry = vault.retire_entry(retired.id, expected_revision=retired.revision)

    async def scenario() -> None:
        async with running(app), mcp_session(app, raw) as client:
            # Owner-only cannot be fetched.
            from password_hub.settings import SettingsService

            visibility = SettingsService(vault)
            for enabled in (False, True, False):
                visibility.update(show_owner_only_metadata=enabled)
                hits = await client.call_tool("search", {"query": owner_only.name})
                assert bool(json.loads(tool_text(hits))["results"]) is enabled
                detail = await client.call_tool("get_entry", {"entry": owner_only.name})
                assert detail.is_error is not enabled
                assert CANARY not in tool_text(detail)
                if enabled:
                    blocked = await client.call_tool(
                        "use_secret", {"entry": owner_only.name, "field": "token", "shell": "bash"}
                    )
                    assert blocked.is_error and "VALIDATION_ERROR" in tool_text(blocked)
            denied = await client.call_tool(
                "use_secret", {"entry": owner_only.name, "field": "token", "shell": "bash"}
            )
            assert denied.is_error
            assert "NOT_FOUND" in tool_text(denied)
            assert CANARY not in tool_text(denied)
            # Retired entries are invisible / unfetchable.
            gone = await client.call_tool(
                "use_secret", {"entry": retired_entry.name, "field": "token", "shell": "bash"}
            )
            assert gone.is_error
            assert "NOT_FOUND" in tool_text(gone)
            # Invalid shell rejected.
            bad_shell = await client.call_tool(
                "use_secret", {"entry": entry.name, "field": "token", "shell": "cmd"}
            )
            assert bad_shell.is_error
            assert "VALIDATION_ERROR" in tool_text(bad_shell)

            # Wrong address fails without consuming the link.
            issued = await client.call_tool(
                "use_secret", {"entry": entry.name, "field": "token", "shell": "bash"}
            )
            wrong_token = extract_link_token(json.loads(tool_text(issued))["command"])
            wrong_ip = raw_client(app, ip=OTHER_IP)
            try:
                wrong = await wrong_ip.get(f"/t/{wrong_token}")
                assert wrong.status_code == 410
                assert wrong.text == ""
            finally:
                await wrong_ip.aclose()
            assert any(
                e.action == "link_refused" and e.outcome == "warning"
                for e in vault.list_activity()
            )

            # The same link still works from the bound address once.
            right_ip = raw_client(app, ip=AUTH_IP)
            try:
                redeemed = await right_ip.get(f"/t/{wrong_token}")
                assert redeemed.status_code == 200
                assert redeemed.text == CANARY
            finally:
                await right_ip.aclose()

            # Expiry: advance the fetch-link clock past the 60 second lifetime.
            expiring = await client.call_tool(
                "use_secret", {"entry": entry.name, "field": "token", "shell": "bash"}
            )
            expiring_token = extract_link_token(json.loads(tool_text(expiring))["command"])
            original_clock = app.state.hub.fetch_links._clock
            app.state.hub.fetch_links._clock = lambda: datetime.now(UTC) + timedelta(
                seconds=120
            )
            try:
                expired = await right_ip_request(app, expiring_token)
                assert expired.status_code == 410
                assert expired.text == ""
            finally:
                app.state.hub.fetch_links._clock = original_clock

            # Retiring an entry after issuing a link makes redemption fail.
            late = await client.call_tool(
                "use_secret", {"entry": entry.name, "field": "token", "shell": "bash"}
            )
            late_token = extract_link_token(json.loads(tool_text(late))["command"])
            current = vault.get_entry(entry.id)
            vault.retire_entry(entry.id, expected_revision=current.revision)
            refused = await right_ip_request(app, late_token)
            assert refused.status_code == 410
            assert refused.text == ""
            assert all(
                CANARY not in json.dumps(e.__dict__, default=str)
                for e in vault.list_activity()
            )

    asyncio.run(scenario())


async def right_ip_request(app: Any, link_token: str) -> httpx2.Response:
    client = raw_client(app, ip=AUTH_IP)
    try:
        return await client.get(f"/t/{link_token}")
    finally:
        await client.aclose()


def test_fetch_endpoint_rate_limited(tmp_path: Path) -> None:
    app, vault = make_full_app(tmp_path)
    entry = make_entry(vault)
    token, raw = vault.create_token("station", entry_scope="all_active")
    app.state.hub.settings.set_limits(
        {"fetch_per_link_per_minute": 5, "fetch_per_ip_per_minute": 1}
    )

    async def scenario() -> None:
        async with running(app), mcp_session(app, raw) as client:
            first = await client.call_tool(
                "use_secret", {"entry": entry.name, "field": "token", "shell": "bash"}
            )
            second = await client.call_tool(
                "use_secret", {"entry": entry.name, "field": "token", "shell": "bash"}
            )
            first_token = extract_link_token(json.loads(tool_text(first))["command"])
            second_token = extract_link_token(json.loads(tool_text(second))["command"])
            http = raw_client(app, ip=AUTH_IP)
            try:
                ok = await http.get(f"/t/{first_token}")
                assert ok.status_code == 200
                blocked = await http.get(f"/t/{second_token}")
                assert blocked.status_code == 410
                assert blocked.text == ""
            finally:
                await http.aclose()
            assert token.id

    asyncio.run(scenario())


def test_owner_instructions_rotation_and_locked_vault(tmp_path: Path) -> None:
    app, vault = make_full_app(tmp_path)
    entry = make_entry(vault)
    token, raw = vault.create_token("station", entry_scope="all_active")
    app.state.hub.settings.set_server_instructions("Custom hub instructions for agents.")

    async def scenario() -> None:
        async with running(app), mcp_session(app, raw) as client:
            assert client.instructions == "Custom hub instructions for agents."
            # Rotate the secret through the owner API.
            owner = raw_client(app, ip="127.0.0.1")
            try:
                login = await owner.post(
                    "/api/v1/auth/unlock", json={"password": PASSWORD}
                )
                assert login.status_code == 200, login.text
                csrf = login.json()["csrf_token"]
                patched = await owner.patch(
                    f"/api/v1/entries/{entry.id}",
                    headers={CSRF: csrf},
                    json={
                        "expected_revision": entry.revision,
                        "fields": [{"label": "token", "value": NEW_SECRET}],
                    },
                )
                assert patched.status_code == 200, patched.text
            finally:
                await owner.aclose()

            use = await client.call_tool(
                "use_secret", {"entry": entry.name, "field": "token", "shell": "bash"}
            )
            assert not use.is_error
            rotate_token = extract_link_token(json.loads(tool_text(use))["command"])
            fetched = await right_ip_request(app, rotate_token)
            assert fetched.status_code == 200
            assert fetched.text == NEW_SECRET
            assert CANARY not in tool_text(use)

            # Locking the vault makes tool calls return a clear HUB_LOCKED error.
            vault.lock()
            locked = await client.call_tool("search", {"query": "example api"})
            assert locked.is_error
            assert "HUB_LOCKED" in tool_text(locked)
            assert CANARY not in tool_text(locked)
            assert NEW_SECRET not in tool_text(locked)

    asyncio.run(scenario())
    assert token.id
