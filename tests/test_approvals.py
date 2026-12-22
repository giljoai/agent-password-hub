"""The "Ask me first" switch: the owner allows each agent use on the website.

Every test that says "nothing happened" looks at the far side: the API stub, the SSH
stub and the table of one-time links. An error code alone proves nothing.
"""

from __future__ import annotations

import asyncio
import json
import threading
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import asyncssh
import httpx2
import pytest
from test_operations_api import (
    AUTH_IP,
    CANARY,
    CSRF,
    PASSWORD,
    _SSHServer,
    local_api_server,
    make_full_app,
    mcp_session,
    running,
    tool_text,
)

import password_hub
from password_hub import approvals
from password_hub.approvals import (
    APPROVAL_SECONDS,
    ASK_FIRST_FIELD,
    MAX_PENDING_PER_TOKEN,
    PENDING_SECONDS,
    REFUSAL_SECONDS,
    ApprovalService,
    fingerprint,
    needs_approval,
    require_approval,
)
from password_hub.db import SCHEMA_VERSION
from password_hub.errors import (
    ApprovalLimitError,
    ApprovalRefusedError,
    ApprovalRequiredError,
    HubError,
)
from password_hub.vault import Vault

REQUIRED_TEXT = (
    "The owner must allow this use on the hub website. Ask the owner, then send the "
    "same call again."
)
REFUSED_TEXT = "The owner refused this use."
ASK = {"label": ASK_FIRST_FIELD, "kind": "plain", "value": "true"}


def test_the_tests_import_this_worktree() -> None:
    assert Path(password_hub.__file__).resolve().is_relative_to(
        Path(__file__).resolve().parents[1]
    )


@dataclass
class Site:
    app: Any
    vault: Vault
    owner: httpx2.AsyncClient
    csrf: str

    def rows(self) -> list[dict[str, Any]]:
        found = self.vault._require_unlocked().query(
            "SELECT * FROM approval_requests ORDER BY created_at, id"
        )
        return [dict(row) for row in found]

    def actions(self) -> list[str]:
        found = self.vault._require_unlocked().query("SELECT action FROM activity ORDER BY id")
        return [str(row["action"]) for row in found]

    async def listed(self) -> list[dict[str, Any]]:
        answer = await self.owner.get("/api/v1/approvals")
        assert answer.status_code == 200, answer.text
        return list(answer.json()["requests"])

    async def waiting(self) -> list[dict[str, Any]]:
        return [item for item in await self.listed() if item["status"] == "pending"]

    async def allow(self, request_id: str) -> httpx2.Response:
        return await self.owner.post(
            f"/api/v1/approvals/{request_id}/allow", headers={CSRF: self.csrf}
        )

    async def refuse(self, request_id: str) -> httpx2.Response:
        return await self.owner.post(
            f"/api/v1/approvals/{request_id}/refuse", headers={CSRF: self.csrf}
        )

    async def allow_the_one_waiting(self) -> str:
        [item] = await self.waiting()
        answer = await self.allow(item["id"])
        assert answer.status_code == 200, answer.text
        assert answer.json()["request"]["status"] == "allowed"
        return str(item["id"])


@asynccontextmanager
async def site(tmp_path: Path) -> AsyncIterator[Site]:
    app, vault = make_full_app(tmp_path)
    async with running(app):
        owner = httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app=app, client=(AUTH_IP, 5000)),
            base_url="http://hub",
        )
        try:
            login = await owner.post("/api/v1/auth/unlock", json={"password": PASSWORD})
            assert login.status_code == 200, login.text
            yield Site(app, vault, owner, str(login.json()["csrf_token"]))
        finally:
            await owner.aclose()


def api_entry(vault: Vault, base_url: str, *, ask: bool = True, name: str = "Asked API") -> Any:
    fields = [
        {"label": "service", "kind": "plain", "value": "Local test API"},
        {"label": "base_url", "kind": "plain", "value": base_url},
        {"label": "token", "kind": "secret", "value": CANARY},
    ]
    return vault.create_entry(
        name=name, entry_type="api_key_or_token", fields=[*fields, ASK] if ask else fields
    )


def ssh_entry(vault: Vault, *, port: int = 1, ask: bool = True) -> Any:
    fields = [
        {"label": "host", "kind": "plain", "value": "127.0.0.1"},
        {"label": "port", "kind": "plain", "value": str(port)},
        {"label": "username", "kind": "plain", "value": "tester"},
        {"label": "private_key", "kind": "secret", "value": "placeholder"},
        {"label": "note_secret", "kind": "secret", "value": CANARY},
    ]
    return vault.create_entry(
        name="Asked server", entry_type="ssh_access", fields=[*fields, ASK] if ask else fields
    )


class Clock:
    """Real time plus what the test adds."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.added = timedelta(0)
        monkeypatch.setattr(approvals, "_now", self)

    def __call__(self) -> datetime:
        return datetime.now(UTC) + self.added

    def advance(self, seconds: float) -> None:
        self.added += timedelta(seconds=seconds)


def is_required(result: Any) -> bool:
    text = tool_text(result)
    return bool(result.is_error) and "APPROVAL_REQUIRED" in text and REQUIRED_TEXT in text


# ---- what "identical" means ---------------------------------------------------


def test_fingerprint_changes_with_everything_that_changes_what_happens() -> None:
    base = fingerprint("ssh_run", "entry-1", "token-1", {"command": "uptime", "sudo": False})
    assert base == fingerprint(
        "ssh_run", "entry-1", "token-1", {"sudo": False, "command": "uptime"}
    )
    assert len(base) == 64
    others = [
        fingerprint("call_api", "entry-1", "token-1", {"command": "uptime", "sudo": False}),
        fingerprint("ssh_run", "entry-2", "token-1", {"command": "uptime", "sudo": False}),
        fingerprint("ssh_run", "entry-1", "token-2", {"command": "uptime", "sudo": False}),
        fingerprint("ssh_run", "entry-1", "token-1", {"command": "uptime ", "sudo": False}),
        fingerprint("ssh_run", "entry-1", "token-1", {"command": "uptime", "sudo": True}),
    ]
    assert len({base, *others}) == 6
    call: dict[str, Any] = {
        "field": "token", "method": "GET", "path": "/a", "query": {}, "headers": {}, "body": None,
    }
    prints = {fingerprint("call_api", "e", "t", call)}
    for key, value in [
        ("field", "other"), ("method", "POST"), ("path", "/b"), ("query", {"a": "1"}),
        ("headers", {"X-A": "1"}), ("body", "x"), ("body", {"x": 1}), ("body", ["x"]),
    ]:
        prints.add(fingerprint("call_api", "e", "t", {**call, key: value}))
    assert len(prints) == 9
    link = {"field": "password", "shell": "bash"}
    assert fingerprint("use_secret", "e", "t", link) != fingerprint(
        "use_secret", "e", "t", {**link, "shell": "powershell"}
    )
    assert fingerprint("use_secret", "e", "t", link) != fingerprint(
        "use_secret", "e", "t", {**link, "field": "token"}
    )


def test_switch_is_off_by_default_and_an_unclear_value_asks(vault: Vault) -> None:
    plain = api_entry(vault, "https://api.example.test", ask=False)
    assert needs_approval(plain) is False
    asked = api_entry(vault, "https://api.example.test", name="Second")
    assert needs_approval(asked) is True
    unclear = vault.update_entry(
        asked.id,
        expected_revision=asked.revision,
        fields=[{"label": ASK_FIRST_FIELD, "kind": "plain", "value": "maybe"}],
    )
    assert needs_approval(unclear) is True


def test_schema_has_the_new_table(vault: Vault) -> None:
    db = vault._require_unlocked()
    assert SCHEMA_VERSION == 9 and db.schema_version == 9
    assert db.query("SELECT * FROM approval_requests") == []


# ---- call_api -----------------------------------------------------------------


def test_call_api_sends_nothing_until_allowed_and_then_exactly_once(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with site(tmp_path) as hub:
            _, raw = hub.vault.create_token("station", entry_scope="all_active")
            with local_api_server() as (base_url, records):
                entry = api_entry(hub.vault, base_url)
                call = {"entry": entry.name, "path": "/things", "query": {"q": "x"}}
                async with mcp_session(hub.app, raw) as agent:
                    first = await agent.call_tool("call_api", call)
                    assert is_required(first), tool_text(first)
                    assert records == []
                    again = await agent.call_tool("call_api", call)
                    assert is_required(again)
                    assert records == []
                    # The same call asked twice is one request for the owner.
                    [waits] = await hub.waiting()
                    assert waits["tool"] == "call_api"
                    assert waits["entry_id"] == entry.id
                    assert waits["token_name"] == "station"
                    assert waits["source_ip"] == AUTH_IP
                    assert "GET /things?q=x" in waits["summary"]

                    await hub.allow_the_one_waiting()
                    assert records == []  # Allow itself sends nothing
                    done = await agent.call_tool("call_api", call)
                    assert not done.is_error, tool_text(done)
                    assert json.loads(tool_text(done))["status"] == 200
                    assert len(records) == 1 and records[0]["path"] == "/things?q=x"

                    second = await agent.call_tool("call_api", call)
                    assert is_required(second)
                    assert len(records) == 1
                    [fresh] = await hub.waiting()
                    assert fresh["id"] != waits["id"]

                    # Allowed for one path is not allowed for another.
                    await hub.allow_the_one_waiting()
                    other = await agent.call_tool("call_api", {**call, "path": "/other"})
                    assert is_required(other)
                    assert len(records) == 1
            statuses = sorted(row["status"] for row in hub.rows())
            assert statuses == ["allowed", "pending", "used"]
            for action in ("approval_requested", "approval_allowed", "approval_used"):
                assert action in hub.actions()

    asyncio.run(scenario())


def test_switch_off_means_no_gate_and_owner_runs_are_never_gated(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with site(tmp_path) as hub:
            _, raw = hub.vault.create_token("station", entry_scope="all_active")
            with local_api_server() as (base_url, records):
                free = api_entry(hub.vault, base_url, ask=False, name="Free API")
                asked = api_entry(hub.vault, base_url, name="Asked API")
                async with mcp_session(hub.app, raw) as agent:
                    direct = await agent.call_tool("call_api", {"entry": free.name})
                    assert not direct.is_error, tool_text(direct)
                    assert len(records) == 1
                owner_call = await hub.owner.post(
                    f"/api/v1/entries/{asked.id}/api-call",
                    headers={CSRF: hub.csrf},
                    json={"path": "/owner"},
                )
                assert owner_call.status_code == 200, owner_call.text
                assert len(records) == 2 and records[1]["path"] == "/owner"
            assert hub.rows() == []

    asyncio.run(scenario())


def test_turning_the_switch_off_or_changing_the_entry_ends_an_approval(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with site(tmp_path) as hub:
            _, raw = hub.vault.create_token("station", entry_scope="all_active")
            with local_api_server() as (base_url, records):
                entry = api_entry(hub.vault, base_url)
                call = {"entry": entry.name, "path": "/things"}
                async with mcp_session(hub.app, raw) as agent:
                    assert is_required(await agent.call_tool("call_api", call))
                    await hub.allow_the_one_waiting()
                    changed = hub.vault.update_entry(
                        entry.id, expected_revision=entry.revision, description="Changed"
                    )
                    # The approval was for the entry as the owner saw it.
                    assert is_required(await agent.call_tool("call_api", call))
                    assert records == []
                    ended = [row for row in hub.rows() if row["status"] == "ended"]
                    assert [row["ended_reason"] for row in ended] == ["entry"]
                    assert "approval_ended" in hub.actions()

                    hub.vault.update_entry(
                        entry.id,
                        expected_revision=changed.revision,
                        fields=[{"label": ASK_FIRST_FIELD, "kind": "plain", "value": "false"}],
                    )
                    free = await agent.call_tool("call_api", call)
                    assert not free.is_error, tool_text(free)
                    assert len(records) == 1
                    assert await hub.waiting() == []

    asyncio.run(scenario())


def test_refuse_then_the_same_call_is_refused_and_sends_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = Clock(monkeypatch)

    async def scenario() -> None:
        async with site(tmp_path) as hub:
            _, raw = hub.vault.create_token("station", entry_scope="all_active")
            with local_api_server() as (base_url, records):
                entry = api_entry(hub.vault, base_url)
                call = {"entry": entry.name, "path": "/things"}
                async with mcp_session(hub.app, raw) as agent:
                    assert is_required(await agent.call_tool("call_api", call))
                    [waits] = await hub.waiting()
                    refused = await hub.owner.post(
                        f"/approvals/{waits['id']}/refuse", data={"csrf_token": hub.csrf}
                    )
                    assert refused.status_code == 303, refused.text
                    answer = await agent.call_tool("call_api", call)
                    assert answer.is_error
                    assert "APPROVAL_REFUSED" in tool_text(answer)
                    assert REFUSED_TEXT in tool_text(answer)
                    assert records == []
                    assert await hub.waiting() == []
                    # A refused request cannot be allowed afterwards.
                    late = await hub.allow(waits["id"])
                    assert late.status_code == 409, late.text
                    assert "approval_refused" in hub.actions()

                    clock.advance(REFUSAL_SECONDS + 1)
                    assert is_required(await agent.call_tool("call_api", call))
                    assert records == []

    asyncio.run(scenario())


def test_a_request_and_an_approval_both_end_by_themselves(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = Clock(monkeypatch)

    async def scenario() -> None:
        async with site(tmp_path) as hub:
            _, raw = hub.vault.create_token("station", entry_scope="all_active")
            with local_api_server() as (base_url, records):
                entry = api_entry(hub.vault, base_url)
                call = {"entry": entry.name, "path": "/things"}
                async with mcp_session(hub.app, raw) as agent:
                    assert is_required(await agent.call_tool("call_api", call))
                    [old] = await hub.waiting()
                    clock.advance(PENDING_SECONDS + 1)
                    late = await hub.allow(old["id"])
                    assert late.status_code == 409, late.text
                    assert await hub.waiting() == []
                    [ended] = hub.rows()
                    assert (ended["status"], ended["ended_reason"]) == ("ended", "no_answer")

                    assert is_required(await agent.call_tool("call_api", call))
                    await hub.allow_the_one_waiting()
                    clock.advance(APPROVAL_SECONDS + 1)
                    assert is_required(await agent.call_tool("call_api", call))
                    assert records == []
                    reasons = sorted(str(row["ended_reason"]) for row in hub.rows())
                    assert reasons == ["None", "no_answer", "not_used"]
                    assert hub.actions().count("approval_ended") == 2
                    assert "approval_used" not in hub.actions()

                    # Just inside both limits it still works.
                    clock.advance(PENDING_SECONDS - 5)
                    await hub.allow_the_one_waiting()
                    clock.advance(APPROVAL_SECONDS - 5)
                    done = await agent.call_tool("call_api", call)
                    assert not done.is_error, tool_text(done)
                    assert len(records) == 1

    asyncio.run(scenario())


def test_a_revoked_tool_cannot_use_its_approval(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with site(tmp_path) as hub:
            token, raw = hub.vault.create_token("station", entry_scope="all_active")
            with local_api_server() as (base_url, records):
                entry = api_entry(hub.vault, base_url)
                call = {"entry": entry.name, "path": "/things"}
                async with mcp_session(hub.app, raw) as agent:
                    assert is_required(await agent.call_tool("call_api", call))
                    await hub.allow_the_one_waiting()
                    hub.vault.revoke_token(token.id)
                    with pytest.raises(HubError) as stopped:
                        await hub.app.state.hub.api_call.call_api(
                            entry.name, path="/things", token=token
                        )
                    assert stopped.value.code == "TOKEN_INVALID"
                    assert records == []
                    try:
                        answer = await agent.call_tool("call_api", call)
                    except Exception:  # the hub closes the session of a stopped tool
                        pass
                    else:
                        assert answer.is_error and "TOKEN_INVALID" in tool_text(answer)
                    assert records == []
                [item] = await hub.listed()
                assert (item["status"], item["ended_reason"]) == ("ended", "token")
                assert (await hub.allow(item["id"])).status_code == 409

    asyncio.run(scenario())


def test_one_token_has_a_limit_of_waiting_requests(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with site(tmp_path) as hub:
            _, raw = hub.vault.create_token("station", entry_scope="all_active")
            with local_api_server() as (base_url, records):
                entry = api_entry(hub.vault, base_url)
                async with mcp_session(hub.app, raw) as agent:
                    for number in range(MAX_PENDING_PER_TOKEN):
                        answer = await agent.call_tool(
                            "call_api", {"entry": entry.name, "path": f"/p{number}"}
                        )
                        assert is_required(answer)
                    full = await agent.call_tool(
                        "call_api", {"entry": entry.name, "path": "/one-more"}
                    )
                    assert full.is_error and "APPROVAL_LIMIT" in tool_text(full)
                    # A call that already waits is still answered as waiting.
                    known = await agent.call_tool("call_api", {"entry": entry.name, "path": "/p0"})
                    assert is_required(known)
                    assert records == []
                    assert len(await hub.waiting()) == MAX_PENDING_PER_TOKEN

    asyncio.run(scenario())


# ---- ssh_run ------------------------------------------------------------------


class _CountingServer(_SSHServer):
    def __init__(self, authorized: asyncssh.SSHKey, connections: list[str]):
        super().__init__(authorized)
        self._connections = connections

    def connection_made(self, conn: Any) -> None:
        self._connections.append("connection")


async def _ssh_stub(
    authorized: asyncssh.SSHKey, connections: list[str], commands: list[str]
) -> asyncssh.SSHAcceptor:
    async def handle(process: Any) -> None:
        raw = process.command
        commands.append(raw.decode() if isinstance(raw, bytes) else str(raw))
        process.stdout.write("done\n")
        process.exit(0)

    def process_factory(process: Any) -> Any:
        asyncio.ensure_future(handle(process))
        return process

    return await asyncssh.create_server(
        lambda: _CountingServer(authorized, connections),
        "127.0.0.1",
        0,
        server_host_keys=[asyncssh.generate_private_key("ssh-ed25519")],
        process_factory=process_factory,
    )


def test_ssh_approval_is_for_one_command_one_tool_and_one_use(tmp_path: Path) -> None:
    async def scenario() -> None:
        connections: list[str] = []
        commands: list[str] = []
        async with site(tmp_path) as hub:
            _, raw = hub.vault.create_token("station", entry_scope="all_active")
            _, other_raw = hub.vault.create_token("other", entry_scope="all_active")
            entry = ssh_entry(hub.vault, ask=False)
            made = await hub.owner.post(
                f"/api/v1/entries/{entry.id}/ssh/generate-key",
                headers={CSRF: hub.csrf},
                json={"expected_revision": entry.revision},
            )
            assert made.status_code == 200, made.text
            server = await _ssh_stub(
                asyncssh.import_public_key(made.json()["public_key"]), connections, commands
            )
            try:
                port = server.sockets[0].getsockname()[1]
                hub.vault.update_entry(
                    entry.id,
                    expected_revision=made.json()["revision"],
                    fields=[{"label": "port", "kind": "plain", "value": str(port)}, ASK],
                )
                # The owner's own test pins the host key and is not gated.
                tested = await hub.owner.post(
                    f"/api/v1/entries/{entry.id}/ssh/test-connection", headers={CSRF: hub.csrf}
                )
                assert tested.status_code == 200, tested.text
                owner_run = await hub.owner.post(
                    f"/api/v1/entries/{entry.id}/ssh-run",
                    headers={CSRF: hub.csrf},
                    json={"command": "echo owner"},
                )
                assert owner_run.status_code == 200, owner_run.text
                assert commands == ["true", "echo owner"] and hub.rows() == []
                del commands[:]
                before = len(connections)

                async with mcp_session(hub.app, raw) as agent, mcp_session(
                    hub.app, other_raw
                ) as other_agent:
                    one = {"entry": entry.name, "command": "echo one"}
                    two = {"entry": entry.name, "command": "echo two"}
                    assert is_required(await agent.call_tool("ssh_run", one))
                    assert len(connections) == before and commands == []
                    [waits] = await hub.waiting()
                    assert (waits["tool"], waits["summary"]) == ("ssh_run", "echo one")

                    await hub.allow_the_one_waiting()
                    # Command B, through the same call an agent makes, is not allowed.
                    assert is_required(await agent.call_tool("ssh_run", two))
                    # Another tool with the very same command is not allowed either.
                    assert is_required(await other_agent.call_tool("ssh_run", one))
                    assert len(connections) == before and commands == []

                    ran = await agent.call_tool("ssh_run", one)
                    assert not ran.is_error, tool_text(ran)
                    assert commands == ["echo one"]
                    assert len(connections) == before + 1

                    assert is_required(await agent.call_tool("ssh_run", one))
                    assert commands == ["echo one"]
                    assert len(connections) == before + 1
            finally:
                server.close()
                await server.wait_closed()

    asyncio.run(scenario())


# ---- use_secret ---------------------------------------------------------------


def test_use_secret_makes_no_link_until_allowed(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with site(tmp_path) as hub:
            _, raw = hub.vault.create_token("station", entry_scope="all_active")
            entry = hub.vault.create_entry(
                name="Asked key",
                entry_type="api_key_or_token",
                fields=[
                    {"label": "service", "kind": "plain", "value": "Example"},
                    {"label": "base_url", "kind": "plain", "value": "https://api.example.test"},
                    {"label": "token", "kind": "secret", "value": "SYNTH_TOKEN_VALUE_1"},
                    {"label": "password", "kind": "secret", "value": CANARY},
                    {"label": "other", "kind": "secret", "value": "SYNTH_OTHER_VALUE_1"},
                    ASK,
                ],
                allowed_modes={"hub", "fetch"},
            )
            db = hub.vault._require_unlocked()

            def links() -> int:
                return int(db.query_one("SELECT count(*) AS n FROM fetch_links")["n"])

            call = {"entry": entry.name, "field": "password", "shell": "bash"}
            async with mcp_session(hub.app, raw) as agent:
                first = await agent.call_tool("use_secret", call)
                assert is_required(first), tool_text(first)
                assert "/t/" not in tool_text(first)
                assert links() == 0 and "link_issued" not in hub.actions()
                [waits] = await hub.waiting()
                assert waits["tool"] == "use_secret" and "password" in waits["summary"]

                await hub.allow_the_one_waiting()
                assert links() == 0
                # Another field or another shell is another use.
                assert is_required(await agent.call_tool("use_secret", {**call, "field": "other"}))
                assert is_required(
                    await agent.call_tool("use_secret", {**call, "shell": "powershell"})
                )
                assert links() == 0

                got = await agent.call_tool("use_secret", call)
                assert not got.is_error, tool_text(got)
                assert "/t/" in json.loads(tool_text(got))["command"]
                assert links() == 1
                assert is_required(await agent.call_tool("use_secret", call))
                assert links() == 1

    asyncio.run(scenario())


def test_get_entry_tells_the_agent_about_the_switch(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with site(tmp_path) as hub:
            _, raw = hub.vault.create_token("station", entry_scope="all_active")
            asked = api_entry(hub.vault, "https://api.example.test")
            free = api_entry(hub.vault, "https://api.example.test", ask=False, name="Free")
            async with mcp_session(hub.app, raw) as agent:
                got = await agent.call_tool("get_entry", {"entry": asked.id})
                detail = json.loads(tool_text(got))
                assert detail["ask_first"] is True
                assert any("APPROVAL_REQUIRED" in line for line in detail["how_to_use"])
                got = await agent.call_tool("get_entry", {"entry": free.id})
                plain = json.loads(tool_text(got))
                assert plain["ask_first"] is False
                assert not any("APPROVAL_REQUIRED" in line for line in plain["how_to_use"])

    asyncio.run(scenario())


# ---- the owner's side ---------------------------------------------------------


def test_allow_and_refuse_need_a_signed_in_owner_and_csrf(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with site(tmp_path) as hub:
            token, _raw = hub.vault.create_token("station", entry_scope="all_active")
            entry = hub.vault.get_entry(
                api_entry(hub.vault, "https://api.example.test").id, reveal_secrets=True
            )
            with pytest.raises(ApprovalRequiredError):
                require_approval(
                    hub.vault, token=token, entry=entry, tool="call_api",
                    params={"path": "/"}, summary="GET /",
                )
            [waits] = await hub.waiting()
            stranger = httpx2.AsyncClient(
                transport=httpx2.ASGITransport(app=hub.app, client=(AUTH_IP, 5001)),
                base_url="http://hub",
            )
            try:
                assert (await stranger.get("/api/v1/approvals")).status_code == 401
                page = await stranger.get("/approvals")
                assert (page.status_code, page.headers["location"]) == (303, "/sign-in")
                for verb in ("allow", "refuse"):
                    api = await stranger.post(f"/api/v1/approvals/{waits['id']}/{verb}")
                    assert api.status_code == 401, api.text
                    forged = await stranger.post(
                        f"/api/v1/approvals/{waits['id']}/{verb}", headers={CSRF: hub.csrf}
                    )
                    assert forged.status_code == 401, forged.text
                    form = await stranger.post(
                        f"/approvals/{waits['id']}/{verb}", data={"csrf_token": hub.csrf}
                    )
                    assert (form.status_code, form.headers["location"]) == (303, "/sign-in")
            finally:
                await stranger.aclose()
            for verb in ("allow", "refuse"):
                no_header = await hub.owner.post(f"/api/v1/approvals/{waits['id']}/{verb}")
                assert no_header.status_code == 403, no_header.text
                wrong = await hub.owner.post(
                    f"/api/v1/approvals/{waits['id']}/{verb}", headers={CSRF: "wrong"}
                )
                assert wrong.status_code == 403, wrong.text
                no_field = await hub.owner.post(f"/approvals/{waits['id']}/{verb}", data={})
                assert no_field.status_code == 403, no_field.text
                bad_field = await hub.owner.post(
                    f"/approvals/{waits['id']}/{verb}", data={"csrf_token": "wrong"}
                )
                assert bad_field.status_code == 403, bad_field.text
            [still] = hub.rows()
            assert still["status"] == "pending"
            assert "approval_allowed" not in hub.actions()
            assert "approval_refused" not in hub.actions()

            missing = await hub.allow("no-such-request")
            assert missing.status_code == 404
            allowed = await hub.owner.post(
                f"/approvals/{waits['id']}/allow", data={"csrf_token": hub.csrf}
            )
            assert allowed.status_code == 303, allowed.text
            assert hub.rows()[0]["status"] == "allowed"
            twice = await hub.owner.post(
                f"/approvals/{waits['id']}/allow", data={"csrf_token": hub.csrf}
            )
            assert twice.status_code == 409

    asyncio.run(scenario())


def test_approvals_page_top_bar_and_menu(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with site(tmp_path) as hub:
            token, _raw = hub.vault.create_token("station", entry_scope="all_active")
            empty = (await hub.owner.get("/approvals")).text
            assert "<h1" in empty and "Approvals" in empty
            assert 'href="/approvals"' in (await hub.owner.get("/entries")).text
            assert "status-waits" not in empty

            entry = hub.vault.get_entry(ssh_entry(hub.vault).id, reveal_secrets=True)
            for command in ("uptime", "df -h"):
                with pytest.raises(ApprovalRequiredError):
                    require_approval(
                        hub.vault, token=token, entry=entry, tool="ssh_run",
                        params={"command": command, "sudo": False}, summary=command,
                        source_address="192.0.2.7",
                    )
            page = (await hub.owner.get("/approvals")).text
            assert "2 approvals wait" in page
            assert "2 approvals wait" in (await hub.owner.get("/entries")).text
            for text in ("Allow once", "Refuse", "Refresh", "uptime", "df -h", "station",
                         "192.0.2.7", "Asked server", "Run this command on the server"):
                assert text in page, text
            assert page.count("Allow once") == 2
            assert "<script>" not in page and "setInterval" not in page

            [first, _second] = await hub.waiting()
            await hub.refuse(first["id"])
            page = (await hub.owner.get("/approvals")).text
            assert "1 approval waits" in page
            assert page.count("Allow once") == 1
            assert "You refused it" in page
            assert page.index("Allow once") < page.index("You refused it")

    asyncio.run(scenario())


def test_the_page_shows_only_the_last_fifty_finished_requests(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with site(tmp_path) as hub:
            token, _raw = hub.vault.create_token("station", entry_scope="all_active")
            entry = hub.vault.get_entry(ssh_entry(hub.vault).id, reveal_secrets=True)
            service = ApprovalService(hub.vault)
            for number in range(55):
                with pytest.raises(ApprovalRequiredError):
                    service.require(
                        token=token, entry=entry, tool="ssh_run",
                        params={"command": f"echo {number}", "sudo": False},
                        summary=f"echo {number}",
                    )
                [waits] = service.waiting()
                service.decide(waits.id, allow=False)
            assert len(await hub.listed()) == 50

    asyncio.run(scenario())


def test_entry_pages_show_and_save_the_switch(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with site(tmp_path) as hub:
            tool, _raw = hub.vault.create_token("station", entry_scope="all_active")
            new_page = (await hub.owner.get("/entries/new")).text
            assert "Ask me first" in new_page
            assert "You allow each use on the website before the hub does it." in new_page
            made = await hub.owner.post(
                "/entries",
                data={
                    "csrf_token": hub.csrf, "entry_type": "api_key_or_token", "name": "Form API",
                    "field__api_key_or_token__service": "Example",
                    "field__api_key_or_token__base_url": "https://api.example.test",
                    "field__api_key_or_token__token": CANARY,
                    "who": "all", "modes": "hub", "ask_first": "1",
                },
            )
            assert made.status_code == 303, made.text
            entry = hub.vault.get_entry_by_name("Form API")
            assert needs_approval(entry) is True

            page = (await hub.owner.get(f"/entries/{entry.id}?change=access")).text
            assert "Ask me first" in page
            assert "You allow each use on the website before the hub does it." in page
            assert "asks you first" in page
            # The switch is not one more value in the lists of the page.
            assert 'name="plain__ask_first"' not in page
            details = (await hub.owner.get(f"/entries/{entry.id}?change=details")).text
            assert "ask_first" not in details and "Ask first" not in details

            off = await hub.owner.post(
                f"/entries/{entry.id}/access",
                data={
                    "csrf_token": hub.csrf, "expected_revision": str(entry.revision),
                    "who": "all", "modes": "hub",
                },
            )
            assert off.status_code == 303, off.text
            entry = hub.vault.get_entry(entry.id)
            assert needs_approval(entry) is False
            assert "asks you first" not in (await hub.owner.get(f"/entries/{entry.id}")).text
            on = await hub.owner.post(
                f"/entries/{entry.id}/access",
                data={
                    "csrf_token": hub.csrf, "expected_revision": str(entry.revision),
                    "who": "all", "modes": "hub", "ask_first": "1",
                },
            )
            assert on.status_code == 303, on.text
            assert needs_approval(hub.vault.get_entry(entry.id)) is True

            # The owner API reads and writes the same switch.
            current = hub.vault.get_entry(entry.id)
            got = await hub.owner.get(f"/api/v1/entries/{entry.id}")
            assert got.json()["entry"]["ask_first"] is True
            patched = await hub.owner.patch(
                f"/api/v1/entries/{entry.id}",
                headers={CSRF: hub.csrf},
                json={"expected_revision": current.revision, "ask_first": False},
            )
            assert patched.status_code == 200, patched.text
            assert patched.json()["entry"]["ask_first"] is False
            created = await hub.owner.post(
                "/api/v1/entries",
                headers={CSRF: hub.csrf},
                json={
                    "name": "API made", "entry_type": "secure_note", "ask_first": True,
                    "fields": [{"label": "note", "kind": "secret", "value": "SYNTH_NOTE_1"}],
                },
            )
            assert created.status_code == 201, created.text
            assert created.json()["entry"]["ask_first"] is True
            del tool

    asyncio.run(scenario())


# ---- no secret anywhere -------------------------------------------------------


def test_canary_is_in_no_page_answer_record_or_error(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with site(tmp_path) as hub:
            _, raw = hub.vault.create_token("station", entry_scope="all_active")
            seen: list[str] = []
            with local_api_server() as (base_url, records):
                api = api_entry(hub.vault, base_url)
                server = ssh_entry(hub.vault)
                async with mcp_session(hub.app, raw) as agent:
                    calls = [
                        ("ssh_run", {"entry": server.name, "command": f"echo {CANARY} > /tmp/x"}),
                        ("call_api", {
                            "entry": api.name,
                            "path": f"/leak/{CANARY}",
                            "query": {"key": CANARY},
                            "headers": {"X-Leak": CANARY},
                            "body": {"value": CANARY},
                        }),
                    ]
                    for tool, arguments in calls:
                        answer = await agent.call_tool(tool, arguments)
                        assert is_required(answer), tool_text(answer)
                        seen.append(tool_text(answer))
                    assert records == []
                    waiting = await hub.waiting()
                    assert len(waiting) == 2
                    assert all("[redacted]" in item["summary"] for item in waiting)
                    seen.append((await hub.owner.get("/approvals")).text)
                    seen.append((await hub.owner.get("/api/v1/approvals")).text)
                    seen.append((await hub.allow(waiting[0]["id"])).text)
                    seen.append((await hub.refuse(waiting[1]["id"])).text)
                    for tool, arguments in calls:
                        if arguments["entry"] == waiting[1]["entry_name"]:
                            answer = await agent.call_tool(tool, arguments)
                            assert "APPROVAL_REFUSED" in tool_text(answer)
                            seen.append(tool_text(answer))
                    seen.append((await hub.owner.get("/approvals")).text)
                    seen.append((await hub.owner.get("/api/v1/approvals")).text)
                    seen.append((await hub.owner.get("/activity")).text)
                    seen.append((await hub.owner.get("/api/v1/activity")).text)
                    seen.append((await hub.owner.get(f"/entries/{server.id}")).text)
            db = hub.vault._require_unlocked()
            for table in ("approval_requests", "activity"):
                seen.append(json.dumps([dict(row) for row in db.query(f"SELECT * FROM {table}")]))
            assert len(hub.rows()) == 2
            for text in seen:
                assert CANARY not in text
                assert CANARY[:16] not in text

    asyncio.run(scenario())


def test_a_long_command_is_cut_for_the_owner_but_not_for_the_check(vault: Vault) -> None:
    token, _raw = vault.create_token("station", entry_scope="all_active")
    entry = vault.get_entry(ssh_entry(vault).id, reveal_secrets=True)
    service = ApprovalService(vault)
    long_a = "echo " + "a" * 5000
    long_b = long_a + "b"
    with pytest.raises(ApprovalRequiredError):
        service.require(
            token=token, entry=entry, tool="ssh_run",
            params={"command": long_a, "sudo": False}, summary=long_a,
        )
    [waits] = service.waiting()
    assert len(waits.summary) <= approvals.SUMMARY_LIMIT
    assert waits.summary.endswith("[cut]")
    service.decide(waits.id, allow=True)
    # The two commands look the same on the page. Only the allowed one passes.
    with pytest.raises(ApprovalRequiredError):
        service.require(
            token=token, entry=entry, tool="ssh_run",
            params={"command": long_b, "sudo": False}, summary=long_b,
        )
    service.require(
        token=token, entry=entry, tool="ssh_run",
        params={"command": long_a, "sudo": False}, summary=long_a,
    )


# ---- single use, also at the same moment --------------------------------------


def test_two_identical_calls_at_once_pass_only_once_through_the_engine(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with site(tmp_path) as hub:
            token, _raw = hub.vault.create_token("station", entry_scope="all_active")
            with local_api_server() as (base_url, records):
                entry = api_entry(hub.vault, base_url)
                engine = hub.app.state.hub.api_call

                for expected in range(1, 6):

                    async def call(path: str = f"/things/{expected}") -> Any:
                        return await engine.call_api(entry.id, path=path, token=token)

                    with pytest.raises(ApprovalRequiredError):
                        await call()
                    await hub.allow_the_one_waiting()
                    results = await asyncio.gather(
                        call(), call(), call(), return_exceptions=True
                    )
                    passed = [item for item in results if isinstance(item, dict)]
                    held = [item for item in results if isinstance(item, ApprovalRequiredError)]
                    assert (len(passed), len(held)) == (1, 2), results
                    assert len(records) == expected
                    # The calls that were held asked again; clear that for the next round.
                    for item in await hub.waiting():
                        await hub.refuse(item["id"])
                    approvals_used = [row for row in hub.rows() if row["status"] == "used"]
                    assert len(approvals_used) == expected

    asyncio.run(scenario())


def test_two_processes_cannot_both_use_one_approval(tmp_path: Path) -> None:
    first, _ = Vault.create(tmp_path / "vault.db", PASSWORD)
    second = Vault(tmp_path / "vault.db")
    second.unlock(PASSWORD)
    try:
        token, _raw = first.create_token("station", entry_scope="all_active")
        entry = first.get_entry(ssh_entry(first).id, reveal_secrets=True)
        for number in range(15):
            params = {"command": f"echo {number}", "sudo": False}

            def use(vault: Vault, params: dict[str, Any] = params) -> None:
                require_approval(
                    vault, token=token, entry=entry, tool="ssh_run",
                    params=params, summary="echo",
                )

            with pytest.raises(ApprovalRequiredError):
                use(first)
            service = ApprovalService(first)
            [waits] = service.waiting()
            service.decide(waits.id, allow=True)
            start = threading.Barrier(4)
            outcomes: list[str] = []

            def worker(vault: Vault, start: threading.Barrier = start,
                       outcomes: list[str] = outcomes) -> None:
                start.wait()
                try:
                    use(vault)
                    outcomes.append("passed")
                except HubError as exc:
                    outcomes.append(exc.code)

            threads = [
                threading.Thread(target=worker, args=(vault,))
                for vault in (first, second, first, second)
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=30)
            assert sorted(outcomes) == ["APPROVAL_REQUIRED"] * 3 + ["passed"], outcomes
            for item in service.waiting():
                service.decide(item.id, allow=False)
    finally:
        second.lock()
        first.lock()


def test_gate_function_outcomes_without_any_engine(vault: Vault) -> None:
    token, _raw = vault.create_token("station", entry_scope="all_active")
    other, _raw = vault.create_token("other", entry_scope="all_active")
    free = vault.get_entry(ssh_entry(vault, ask=False).id, reveal_secrets=True)
    service = ApprovalService(vault)
    arguments: dict[str, Any] = {
        "tool": "run_with_secret", "params": {"program": "deploy"}, "summary": "deploy",
    }
    # Owner runs and entries without the switch pass without any record.
    service.require(token=None, entry=free, **arguments)
    service.require(token=token, entry=free, **arguments)
    asked = vault.update_entry(free.id, expected_revision=free.revision, fields=[ASK])
    service.require(token=None, entry=asked, **arguments)
    assert service.waiting() == [] and service.count_waiting() == 0

    with pytest.raises(ApprovalRequiredError) as held:
        service.require(token=token, entry=asked, **arguments)
    assert held.value.message == REQUIRED_TEXT
    assert service.count_waiting() == 1
    [waits] = service.waiting()
    assert waits.tool == "run_with_secret"
    service.decide(waits.id, allow=True)
    with pytest.raises(ApprovalRequiredError):
        service.require(token=other, entry=asked, **arguments)
    service.require(token=token, entry=asked, **arguments)
    [mine] = [item for item in service.recent() if item.token_id == token.id]
    assert mine.status == "used"

    [theirs] = service.waiting()
    service.decide(theirs.id, allow=False)
    with pytest.raises(ApprovalRefusedError) as refused:
        service.require(token=other, entry=asked, **arguments)
    assert refused.value.message == REFUSED_TEXT
    with pytest.raises(HubError) as unknown:
        service.require(
            token=token, entry=asked, tool="made_up", params={}, summary=""
        )
    assert unknown.value.code == "VALIDATION_ERROR"
    assert ApprovalLimitError.code == "APPROVAL_LIMIT"

    # A retired entry ends what waits for it.
    with pytest.raises(ApprovalRequiredError):
        service.require(token=token, entry=asked, **arguments)
    vault.retire_entry(asked.id, expected_revision=asked.revision)
    assert service.count_waiting() == 0
    assert service.waiting() == []
    assert service.recent()[0].ended_reason == "entry"


def test_a_restore_brings_back_no_request(tmp_path: Path) -> None:
    source, _ = Vault.create(tmp_path / "source.db", PASSWORD)
    token, _raw = source.create_token("station", entry_scope="all_active")
    entry = source.get_entry(ssh_entry(source).id, reveal_secrets=True)
    service = ApprovalService(source)
    for command, allow in (("echo one", True), ("echo two", None)):
        with pytest.raises(ApprovalRequiredError):
            service.require(
                token=token, entry=entry, tool="ssh_run",
                params={"command": command, "sudo": False}, summary=command,
            )
        if allow:
            [waits] = service.waiting()
            service.decide(waits.id, allow=True)
    assert len(source._require_unlocked().query("SELECT * FROM approval_requests")) == 2
    data = source.create_backup()
    source.lock()
    Vault.restore_backup(data, tmp_path / "restored.db", password=PASSWORD)
    restored = Vault(tmp_path / "restored.db")
    restored.unlock(PASSWORD)
    try:
        assert restored._require_unlocked().query("SELECT * FROM approval_requests") == []
        assert needs_approval(restored.get_entry(entry.id)) is True
    finally:
        restored.lock()


def test_run_with_secret_makes_no_link_until_this_exact_run_is_allowed(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with site(tmp_path) as hub:
            _, raw = hub.vault.create_token("station", entry_scope="all_active")
            entry = hub.vault.create_entry(
                name="Asked database",
                entry_type="api_key_or_token",
                fields=[
                    {"label": "service", "kind": "plain", "value": "Example"},
                    {"label": "base_url", "kind": "plain", "value": "https://api.example.test"},
                    {"label": "token", "kind": "secret", "value": CANARY},
                    ASK,
                ],
                allowed_modes={"hub", "fetch"},
            )
            db = hub.vault._require_unlocked()

            def links() -> int:
                return int(db.query_one("SELECT count(*) AS n FROM fetch_links")["n"])

            call = {
                "entry": entry.name,
                "command": "report --all",
                "shell": "bash",
                "env": {"API_TOKEN": "token"},
            }
            async with mcp_session(hub.app, raw) as agent:
                first = await agent.call_tool("run_with_secret", call)
                assert is_required(first), tool_text(first)
                assert "/t/" not in tool_text(first) and CANARY not in tool_text(first)
                assert links() == 0 and "link_issued" not in hub.actions()
                [waits] = await hub.waiting()
                assert waits["tool"] == "run_with_secret"
                assert "report --all" in waits["summary"] and CANARY not in waits["summary"]

                await hub.allow_the_one_waiting()
                # Another command or another variable name is another use.
                other = await agent.call_tool("run_with_secret", {**call, "command": "report; id"})
                assert is_required(other)
                renamed = await agent.call_tool(
                    "run_with_secret", {**call, "env": {"OTHER_NAME": "token"}}
                )
                assert is_required(renamed)
                assert links() == 0

                got = await agent.call_tool("run_with_secret", call)
                assert not got.is_error, tool_text(got)
                assert "/t/" in json.loads(tool_text(got))["command"]
                assert links() == 1
                assert is_required(await agent.call_tool("run_with_secret", call))
                assert links() == 1

    asyncio.run(scenario())


def test_the_owner_sees_the_data_of_a_request_with_secrets_replaced(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with site(tmp_path) as hub:
            _, raw = hub.vault.create_token("station", entry_scope="all_active")
            with local_api_server() as (base_url, records):
                entry = api_entry(hub.vault, base_url)
                async with mcp_session(hub.app, raw) as agent:
                    short = {"content": "203.0.113.9", "name": "shop", "key": CANARY}
                    answer = await agent.call_tool(
                        "call_api", {"entry": entry.name, "path": "/records", "body": short}
                    )
                    assert is_required(answer), tool_text(answer)
                    long_body = "x" * 5000 + "END_MARK"
                    answer = await agent.call_tool(
                        "call_api", {"entry": entry.name, "path": "/big", "body": long_body}
                    )
                    assert is_required(answer), tool_text(answer)
                assert records == []
                waiting = await hub.waiting()
                by_path = {item["summary"].split("\n")[0]: item["summary"] for item in waiting}
                shown = by_path["GET /records"]
                assert "Body (" in shown and "203.0.113.9" in shown and '"name"' in shown
                assert CANARY not in shown and "[redacted]" in shown
                big = by_path["GET /big"]
                assert "Body (5008 bytes)" in big and "[cut]" in big and "END_MARK" not in big
                page = (await hub.owner.get("/approvals")).text
                assert "203.0.113.9" in page and CANARY not in page

    asyncio.run(scenario())
