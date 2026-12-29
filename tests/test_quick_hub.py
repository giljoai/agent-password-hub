"""Lock, sign-in and the rest of the hub answer at once, whatever another call waits for.

Everything runs on one event loop, as in the real process. A step that hangs waits for an
event of the test, so a hub that stands still misses the one-second limit.
"""

from __future__ import annotations

import asyncio
import contextvars
import inspect
import json
import re
import threading
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from contextlib import asynccontextmanager
from datetime import timedelta
from pathlib import Path
from typing import Any, TypeVar

import anyio.to_thread
import httpx
import httpx2
import pytest
import sqlcipher3
import test_automatic_open as automatic
from test_automatic_open import CANARY, PASSWORD, Hub, browser, sign_in
from test_full_disk_log_and_leftovers import Disk
from test_recovery_and_restart_gaps import HttpClient, Remote, quiet_browser

import password_hub.api_deps as api_deps_module
import password_hub.owner_api as owner_api_module
import password_hub.vault as vault_module
import password_hub.website as website_module
from password_hub import Vault
from password_hub.activity import ActivityLog
from password_hub.api_call import ApiCallEngine
from password_hub.approvals import ASK_FIRST_FIELD
from password_hub.backup import commit_restore
from password_hub.db import Database
from password_hub.errors import (
    ApprovalRequiredError,
    BackupError,
    DatabaseBusyError,
    HubError,
    HubLockedError,
    NotFoundError,
    TokenError,
)
from password_hub.fetch_links import FetchLinkService
from password_hub.keyring import write_key_file
from password_hub.maintenance import MaintenanceService
from password_hub.models import AgentToken, ImportProposal
from password_hub.sessions import SessionService
from password_hub.settings import DEFAULT_SERVER_INSTRUCTIONS
from password_hub.ssh_ops import SshEngine

hub = automatic.hub

NEW_PASSWORD = "synthetic new password"
WEBSITE, API = "website", "api"
T = TypeVar("T")


class Hang:
    """A step that ends only when the test lets it go on."""

    def __init__(self) -> None:
        self.reached = 0
        self._go = threading.Event()

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        self.reached += 1
        assert self._go.wait(20), "nobody let it go on"
        return []

    def before(self, real: Callable[..., Any]) -> Callable[..., Any]:
        def call(*args: Any, **kwargs: Any) -> Any:
            self()
            return real(*args, **kwargs)

        return call

    def end(self) -> None:
        self._go.set()


@pytest.fixture()
def hang() -> Iterator[Hang]:
    step = Hang()
    yield step
    step.end()


@pytest.fixture()
def other_process(hub: Hub) -> Iterator[Any]:
    """A second connection that can hold the database."""
    conn = hub.vault()._require_unlocked().conn
    yield conn
    conn.close()


def at_once(answer: Awaitable[T]) -> Awaitable[T]:
    return asyncio.wait_for(answer, 1)


async def until(reached: Callable[[], bool]) -> None:
    async with asyncio.timeout(10):
        while not reached():
            await asyncio.sleep(0.01)


@asynccontextmanager
async def connected(app: Any) -> AsyncIterator[httpx2.AsyncClient]:
    async with app.router.lifespan_context(app), another_browser(app) as client:
        yield client


def another_browser(app: Any) -> httpx2.AsyncClient:
    transport = httpx2.ASGITransport(app=app, client=("127.0.0.1", 55000))
    return httpx2.AsyncClient(transport=transport, base_url="http://hub")


async def owner(client: httpx2.AsyncClient, password: str = PASSWORD) -> dict[str, str]:
    answer = await client.post("/api/v1/auth/unlock", json={"password": password})
    assert answer.status_code == 200, answer.text
    return {"X-CSRF-Token": str(answer.json()["csrf_token"])}


async def press_lock(client: httpx2.AsyncClient, where: str, csrf: dict[str, str]) -> Any:
    if where == WEBSITE:
        return await client.post("/lock", data={"csrf_token": csrf["X-CSRF-Token"]})
    return await client.post("/api/v1/auth/lock", headers=csrf)


class Agent:
    """Raw MCP calls, many at a time."""

    def __init__(self, client: httpx2.AsyncClient, token: str) -> None:
        self._client = client
        self._headers = {
            "authorization": f"Bearer {token}",
            "accept": "application/json, text/event-stream",
        }

    async def start(self) -> Agent:
        answer = await self._post(
            "initialize",
            {
                "protocolVersion": "2025-06-18", "capabilities": {},
                "clientInfo": {"name": "synthetic", "version": "1"},
            },
        )
        self._headers["mcp-session-id"] = answer.headers["mcp-session-id"]
        self._headers["mcp-protocol-version"] = "2025-06-18"
        return self

    async def _post(self, method: str, params: dict[str, Any], number: int = 1) -> Any:
        body = {"jsonrpc": "2.0", "id": number, "method": method, "params": params}
        answer = await self._client.post("/mcp", headers=self._headers, json=body)
        assert answer.status_code == 200, answer.text
        return answer

    async def call(self, tool: str, number: int = 1, **arguments: Any) -> str:
        params = {"name": tool, "arguments": arguments}
        return str((await self._post("tools/call", params, number)).text)

    def searches(self, how_many: int) -> list[asyncio.Task[str]]:
        return [
            asyncio.create_task(self.call("search", number, query="synthetic"))
            for number in range(100, 100 + how_many)
        ]


# ---- 1. another process holds the database -------------------------------------------


@pytest.mark.parametrize("hold", ["BEGIN IMMEDIATE", "BEGIN EXCLUSIVE"])
@pytest.mark.parametrize("where", [WEBSITE, API])
def test_lock_ends_the_wait_of_many_agents(
    hub: Hub, other_process: Any, monkeypatch: pytest.MonkeyPatch, where: str, hold: str
) -> None:
    monkeypatch.setattr("password_hub.db.BUSY_SECONDS", 30)
    app = hub.start()
    waiting = 0
    # The last step before each call meets the busy database.
    owner_of, name = (
        (ActivityLog, "record") if hold == "BEGIN IMMEDIATE" else (Vault, "verify_token")
    )
    real = getattr(owner_of, name)

    def counted(*args: Any, **kwargs: Any) -> Any:
        nonlocal waiting
        waiting += 1
        return real(*args, **kwargs)

    async def run() -> None:
        async with connected(app) as client, another_browser(app) as stranger:
            csrf = await owner(client)
            agent = await Agent(stranger, hub.agent_token).start()
            monkeypatch.setattr(owner_of, name, counted)
            other_process.execute(hold)
            calls = agent.searches(10)
            await until(lambda: waiting >= 10)
            assert (await at_once(client.get("/healthz"))).json()["locked"] is False
            assert (await at_once(stranger.get("/sign-in"))).status_code == 200
            assert (await at_once(client.get("/sign-in"))).headers["location"] == "/entries"
            assert (await at_once(press_lock(client, where, {"X-CSRF-Token": "x"}))).status_code
            assert not app.state.vault.locked and not any(call.done() for call in calls)
            await at_once(press_lock(client, where, csrf))
            assert app.state.vault.locked
            for answer in await at_once(asyncio.gather(*calls)):
                assert "HUB_LOCKED: Vault is locked" in answer

    asyncio.run(run())


@pytest.mark.parametrize("hold", ["BEGIN IMMEDIATE", "BEGIN EXCLUSIVE"])
def test_many_callers_wait_side_by_side_and_not_one_after_another(
    hub: Hub, other_process: Any, monkeypatch: pytest.MonkeyPatch, hold: str
) -> None:
    monkeypatch.setattr("password_hub.db.BUSY_SECONDS", 0.5)
    vault = hub.vault()
    other_process.execute(hold)
    ended: list[float] = []

    def call() -> None:
        with pytest.raises(DatabaseBusyError):
            vault.agent_search(hub.agent_token, "synthetic")
        ended.append(time.monotonic() - began)

    began = time.monotonic()
    threads = [threading.Thread(target=call) for _ in range(8)]
    for thread in threads:
        thread.start()
    if hold == "BEGIN IMMEDIATE":  # reading is still possible, between the tries
        assert vault.list_entries() and time.monotonic() - began < 0.4
    for thread in threads:
        thread.join()
    assert len(ended) == 8 and min(ended) > 0.4 and max(ended) < 1.5
    other_process.rollback()
    assert vault.agent_search(hub.agent_token, "synthetic")


def test_readers_wait_side_by_side_while_a_change_waits_to_begin(
    hub: Hub, other_process: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("password_hub.db.BUSY_SECONDS", 1.0)
    db = hub.vault()._require_unlocked()
    other_process.execute("BEGIN IMMEDIATE")
    took: list[float] = []

    def change() -> None:
        with pytest.raises(DatabaseBusyError), db.transaction():
            pass

    def read() -> None:
        began = time.monotonic()
        with pytest.raises(DatabaseBusyError):
            db.query("SELECT * FROM meta")
        took.append(time.monotonic() - began)

    changes = [threading.Thread(target=change) for _ in range(3)]
    for thread in changes:
        thread.start()
    time.sleep(0.2)  # they wait, and give the connection to others between the tries
    other_process.rollback()
    other_process.execute("BEGIN EXCLUSIVE")
    readers = [threading.Thread(target=read) for _ in range(5)]
    for thread in readers:
        thread.start()
    for thread in changes + readers:
        thread.join()
    other_process.rollback()
    assert len(took) == 5 and max(took) < 2.5


def test_a_change_that_began_is_saved_when_lock_comes(hub: Hub) -> None:
    vault = hub.vault()
    thread = threading.Thread(target=vault.lock)
    with vault.change():
        vault.update_entry(hub.entry.id, expected_revision=1, description="first part")
        db = vault._require_unlocked()
        thread.start()
        while not db._wait.closing:
            time.sleep(0.001)
        vault.update_entry(hub.entry.id, expected_revision=2, description="complete")
    thread.join()
    with pytest.raises(HubLockedError):
        db.query("SELECT 1")
    assert hub.vault().get_entry(hub.entry.id).description == "complete"


def test_waiting_refusals_of_an_ended_token_leave_one_record(
    hub: Hub, other_process: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    vault = hub.vault()
    token = vault.verify_token(hub.agent_token)
    vault._require_unlocked().execute(
        "UPDATE agent_tokens SET expires_at = '2020-01-01T00:00:00+00:00'"
    )
    begin, waiting = Database._begin, []

    def counted(self: Database) -> None:
        waiting.append(self)
        begin(self)

    monkeypatch.setattr(Database, "_begin", counted)
    other_process.execute("BEGIN IMMEDIATE")
    threads = [
        threading.Thread(target=vault.note_ended_token, args=(token.id,)) for _ in range(5)
    ]
    for thread in threads:
        thread.start()
    while len(waiting) < 5:
        time.sleep(0.001)
    other_process.rollback()
    for thread in threads:
        thread.join()
    refused = [event for event in vault.list_activity() if event.action == "token_expired"]
    assert len(refused) == 1


# ---- 2. separate places --------------------------------------------------------------


KEY_FILE_FORM = {
    "server_instructions": "Synthetic", "link_lifetime_seconds": "60",
    "key_file_submitted": "1", "key_file_enabled": "1",
}


@pytest.mark.parametrize("where", [WEBSITE, API])
def test_lock_sign_in_and_recovery_need_none_of_the_shared_places(
    hub: Hub, monkeypatch: pytest.MonkeyPatch, hang: Hang, where: str
) -> None:
    monkeypatch.setattr(vault_module, "write_key_file", hang)
    app = hub.start()

    async def run() -> None:
        async with connected(app) as client, another_browser(app) as late:
            csrf = await owner(client)
            agent = await Agent(client, hub.agent_token).start()
            anyio.to_thread.current_default_thread_limiter().total_tokens = 1
            form = {"csrf_token": csrf["X-CSRF-Token"], **KEY_FILE_FORM}
            stuck = asyncio.create_task(client.post("/settings", data=form))
            await until(lambda: hang.reached == 1)

            assert (await at_once(late.get("/healthz"))).status_code == 200
            assert (await at_once(late.get("/"))).headers["location"] == "/sign-in"
            for page in ("/sign-in", "/static/style.css", "/recover"):
                assert (await at_once(late.get(page))).status_code == 200
            assert "Synthetic API" in await at_once(agent.call("search", query="synthetic"))
            password = {"password": PASSWORD}
            recovery = {"recovery_key": hub.recovery_key, "new_password": NEW_PASSWORD}
            if where == WEBSITE:
                signed_in = await at_once(late.post("/sign-in", data=password))
                assert signed_in.headers["location"] == "/entries"
            else:
                await at_once(owner(late))
            await at_once(press_lock(client, where, csrf))
            assert app.state.vault.locked
            if where == WEBSITE:
                recovered = await at_once(late.post("/recover", data=recovery))
            else:
                recovered = await at_once(late.post("/api/v1/auth/recover", json=recovery))
            assert recovered.status_code == 200, recovered.text
            assert not stuck.done()
            hang.end()
            await stuck

    asyncio.run(run())


def test_agents_cannot_use_up_the_places_of_the_website(
    hub: Hub, monkeypatch: pytest.MonkeyPatch, hang: Hang
) -> None:
    app = hub.start()

    async def run() -> None:
        async with connected(app) as client, another_browser(app) as agents:
            await owner(client)
            agent = await Agent(agents, hub.agent_token).start()
            monkeypatch.setattr(Vault, "agent_search", hang)
            calls = agent.searches(45)  # more than all shared places
            await until(lambda: hang.reached >= 20)
            assert (await at_once(client.get("/entries"))).status_code == 200
            hang.end()
            # The calls beyond the limit waited. None is lost.
            answers = await asyncio.wait_for(asyncio.gather(*calls), 20)
            assert all('"isError":false' in answer for answer in answers)
            assert hang.reached == 45

    asyncio.run(run())


# ---- 3. a key-file folder that hangs -------------------------------------------------


def files_with_the_key(hub: Hub) -> set[str]:
    folders = (hub.key_file.parent, hub.db_path.parent.parent)
    return {
        str(path) for folder in folders for path in folder.iterdir()
        if path.is_file() and path.read_bytes() == hub.key_hex.encode()
    }


@pytest.mark.parametrize("meanwhile", ["lock", "recovery", "restore"])
@pytest.mark.parametrize("change", ["turn on", "move"])
def test_key_file_change_that_hangs(
    hub: Hub, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, hang: Hang,
    change: str, meanwhile: str,
) -> None:
    """The hub goes on, and the change is taken back when the folder answers again."""
    app = hub.start()
    if change == "turn on":
        app.state.vault.set_key_file_enabled(False)
    data = app.state.vault.create_backup()
    target = tmp_path / "elsewhere.key"
    save = {"key_file_enabled": True, "key_file_path": str(target)}
    still_running = "Another change of the key file is still running"

    async def run() -> None:
        async with connected(app) as client, another_browser(app) as later:
            csrf = await owner(client)
            with monkeypatch.context() as patched:
                patched.setattr(vault_module, "write_key_file", hang.before(write_key_file))
                slow = asyncio.create_task(
                    client.patch("/api/v1/settings", headers=csrf, json=save)
                )
                await until(lambda: hang.reached == 1)
                password = PASSWORD
                if meanwhile == "lock":
                    await at_once(press_lock(client, API, csrf))
                elif meanwhile == "recovery":
                    password = NEW_PASSWORD
                    body = {"recovery_key": hub.recovery_key, "new_password": password}
                    answer = await at_once(client.post("/api/v1/auth/recover", json=body))
                    assert answer.status_code == 200
                else:
                    headers = {"X-Backup-Password": PASSWORD, "X-Backup-Confirm": "1", **csrf}
                    answer = await asyncio.wait_for(
                        client.post("/api/v1/backup/restore", content=data, headers=headers), 5
                    )
                    assert answer.status_code == 200, answer.text
                assert app.state.vault.locked

                csrf = await at_once(owner(later, password))
                patched.setattr(vault_module, "KEY_FILE_WAIT_SECONDS", 0)
                refused = await at_once(
                    later.patch("/api/v1/settings", headers=csrf, json=save)
                )
                assert refused.status_code == 400 and still_running in refused.text
                hang.end()
                assert (await slow).status_code in (400, 423)

            assert not target.exists(), "a change that was not saved left its key file"
            info = (await later.get("/api/v1/settings")).json()["settings"]["key_file"]
            assert info["enabled"] is (change == "move")
            assert files_with_the_key(hub) <= {info["path"], info["other_path"]}
            saved = await later.patch("/api/v1/settings", headers=csrf, json=save)
            assert saved.status_code == 200, saved.text
            info = saved.json()["settings"]["key_file"]
            assert (info["enabled"], info["other_path"]) == (True, None)
            assert files_with_the_key(hub) == {info["path"]} == {str(target)}

    asyncio.run(run())


# ---- 4. nothing waits on the event loop ----------------------------------------------


def test_no_step_that_can_wait_runs_on_the_event_loop(
    hub: Hub, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    found: list[str] = []

    def in_a_thread(where: Any, name: str) -> None:
        real = getattr(where, name)

        def call(*args: Any, **kwargs: Any) -> Any:
            try:
                asyncio.get_running_loop()
            except RuntimeError:
                return real(*args, **kwargs)
            caller = inspect.stack()[1]
            found.append(f"{name} in {caller.filename}:{caller.lineno}")
            return real(*args, **kwargs)

        monkeypatch.setattr(where, name, call)

    app = hub.start()
    vault = app.state.vault
    grants = ["create_entry", "update_entry_metadata", "rotate_secret", "request_retirement"]
    _, token = vault.create_token("synthetic writer", entry_scope="all_active", grants=grants)
    ssh = vault.create_entry(
        name="Synthetic SSH",
        entry_type="ssh_access",
        fields=[
            {"label": "host", "kind": "plain", "value": "127.0.0.1"},
            {"label": "port", "kind": "plain", "value": "1"},
            {"label": "username", "kind": "plain", "value": "synthetic"},
            {"label": "private_key", "kind": "secret", "value": "synthetic"},
        ],
    )
    folder = tmp_path / "import"
    folder.mkdir()
    (folder / "synthetic.env").write_text("SYNTHETIC_TOKEN=synthetic value\n")
    data = vault.create_backup()
    for where, name in (
        (Database, "use"), (Database, "__init__"), (Vault, "lock"), (Vault, "recover"),
        (Vault, "import_scan_directory"), (Vault, "import_scan_files"),
        (owner_api_module, "prepare_restore"), (owner_api_module, "commit_restore"),
    ):
        in_a_thread(where, name)

    async def run() -> None:
        async with connected(app) as client:
            csrf = await owner(client)
            form = {"csrf_token": csrf["X-CSRF-Token"]}
            agent = await Agent(client, token).start()
            name = hub.entry.name
            revision = {"expected_revision": 1}
            calls = [
                await agent.call("search", query="synthetic"),
                await agent.call("get_entry", entry=name),
                await agent.call("use_secret", entry=name, field="token", shell="bash"),
                await agent.call("call_api", entry=name, method="POST"),
                await agent.call("ssh_run", entry=ssh.name, command="true"),
                await agent.call("rotate_secret", entry=name, field="token", **revision),
                await agent.call("create_entry", entry_type="other", metadata={"name": "New"}),
                await agent.call(
                    "update_entry_metadata", entry=ssh.name, metadata={"description": "x"},
                    **revision,
                ),
                await agent.call("request_retirement", entry=ssh.name),
            ]
            refused = ["isError\":true" in call for call in calls]
            assert refused == [False] * 3 + [True] * 2 + [False] * 4, calls
            text = json.loads(calls[5])["result"]["content"][0]["text"]
            ticket = json.loads(text)["deposit_url"].split("/deposit/")[1]
            await client.post(f"/deposit/{ticket}", json={"value": "synthetic"})
            await client.get("/t/unknown")

            route = f"/api/v1/entries/{ssh.id}"
            revision = {"expected_revision": 2}
            await client.post(f"{route}/ssh/generate-key", headers=csrf, json=revision)
            bad_key = {"private_key": "x", "expected_revision": 3}
            await client.post(f"{route}/ssh/import-key", headers=csrf, json=bad_key)
            await client.post(f"{route}/ssh/test-connection", headers=csrf)
            await client.get(f"{route}/ssh/host-key")
            await client.post(f"{route}/ssh/accept-host-key", headers=csrf)
            await client.post(f"{route}/ssh-run", headers=csrf, json={"command": "true"})
            call = {"method": "POST"}
            await client.post(f"{route}/api-call", headers=csrf, json=call)

            for path, body in (
                ("/entries", {"entry_type": "other"}), (f"/entries/{ssh.id}/edit", {}),
                (f"/entries/{ssh.id}/retire", revision), ("/tokens", {"name": "synthetic"}),
                ("/settings", KEY_FILE_FORM), ("/settings/backup-now", {}),
                ("/import/propose", {"directory": str(folder)}),
                ("/import/unknown/confirm", {}),
                ("/retirement-requests/unknown/approve", {}),
            ):
                assert (await client.post(path, data={**form, **body})).status_code < 500
            for path in ("/entries/preview-access", "/tokens/preview-access"):
                await client.post(path, headers={"X-CSRF-Token": form["csrf_token"]}, json={})
            upload = {"files": ("synthetic.env", b"SYNTHETIC_TOKEN=x\n")}
            for where in ("/import/propose", "/api/v1/import/propose"):
                answer = await client.post(where, files=upload, data=form, headers=csrf)
                assert answer.status_code == 200, answer.text
            body = {"directory": str(folder)}
            answer = await client.post("/api/v1/import/propose", headers=csrf, json=body)
            assert answer.status_code == 200, answer.text
            headers = {"X-Backup-Password": PASSWORD, "X-Backup-Confirm": "1", **csrf}
            answer = await client.post("/api/v1/backup/restore", content=data, headers=headers)
            assert answer.status_code == 200, answer.text
            await client.post("/sign-in", data={"password": PASSWORD})
            await client.post("/logout", data={"csrf_token": client.cookies["gph_csrf"]})
            recovery = {"recovery_key": hub.recovery_key, "new_password": NEW_PASSWORD}
            assert (await client.post("/recover", data=recovery)).status_code == 200

    asyncio.run(run())
    assert found == []


# ---- 5. what one event loop did one after another ------------------------------------


def test_one_import_is_never_applied_twice(
    hub: Hub, monkeypatch: pytest.MonkeyPatch, hang: Hang
) -> None:
    app = hub.start()
    state = app.state.hub
    proposal = ImportProposal(name="New", entry_type="other", description="", fields={})
    state.import_proposals["synthetic"] = ([proposal], time.time())
    slow = hang.before(website_module._apply_edited_import)
    monkeypatch.setattr(website_module, "_apply_edited_import", slow)

    async def run() -> None:
        async with connected(app) as client:
            csrf = await owner(client)
            form = {"csrf_token": csrf["X-CSRF-Token"], "confirm": "1", "type_0": "other"}
            first = asyncio.create_task(client.post("/import/synthetic/confirm", data=form))
            await until(lambda: hang.reached == 1)
            second = await client.post(
                "/api/v1/import/synthetic/confirm", headers=csrf, json={"confirm": True}
            )
            assert second.status_code == 404, second.text
            hang.end()
            assert "Import result" in (await first).text

    asyncio.run(run())
    with pytest.raises(NotFoundError), state.import_proposal("synthetic"):
        pass
    state.import_proposals["failed"] = ([proposal], time.time())
    with pytest.raises(HubError), state.import_proposal("failed") as proposals:
        app.state.vault.import_apply(proposals, confirm=False)
    with state.import_proposal("failed"):
        pass  # still there for another try


def test_lock_asks_for_a_session_that_is_still_valid(hub: Hub) -> None:
    app = hub.start()
    sessions = app.state.hub.sessions
    for end in ("logout", "too long ago"):
        client = browser(app)
        csrf = sign_in(client)
        cookies = dict(client.cookies)
        if end == "logout":
            assert client.post("/api/v1/auth/logout", headers=csrf).status_code == 200
        else:
            now = sessions._clock
            sessions._clock = lambda now=now: now() + timedelta(minutes=31)
        old = browser(app, cookies)
        assert old.post("/api/v1/auth/lock", headers=csrf).status_code == 401
        page = old.post("/lock", data={"csrf_token": csrf["X-CSRF-Token"]})
        assert page.headers["location"] == "/sign-in"
        assert old.get("/").headers["location"] == "/sign-in"
        assert not app.state.vault.locked


# ---- 6. strangers --------------------------------------------------------------------


@pytest.mark.parametrize("where", [WEBSITE, API])
def test_strangers_cannot_hold_up_lock_or_agents(
    hub: Hub, monkeypatch: pytest.MonkeyPatch, hang: Hang, where: str
) -> None:
    app = hub.start()

    async def run() -> None:
        async with connected(app) as client, another_browser(app) as stranger:
            csrf = await owner(client)
            agent = await Agent(client, hub.agent_token).start()
            app.state.hub.login_limiter.allow = lambda *args, **kwargs: True
            monkeypatch.setattr(Vault, "unlock", hang)
            monkeypatch.setattr(FetchLinkService, "redeem", hang)
            anyio.to_thread.current_default_thread_limiter().total_tokens = 1
            calls = [stranger.post("/sign-in", data={"password": "x"}) for _ in range(30)]
            calls += [stranger.get("/t/unknown") for _ in range(30)]
            stuck = [asyncio.create_task(call) for call in calls]
            await until(lambda: hang.reached == 12 + 8)  # all places that they can fill
            assert "Synthetic API" in await at_once(agent.call("search", query="synthetic"))
            assert (await at_once(client.get("/entries"))).status_code == 200
            await at_once(press_lock(client, where, csrf))
            assert app.state.vault.locked
            for call in stuck:
                call.cancel()
            hang.end()
            await asyncio.gather(*stuck, return_exceptions=True)

    asyncio.run(run())


def test_strangers_never_reach_the_database(
    hub: Hub, other_process: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("password_hub.db.BUSY_SECONDS", 30)
    app = hub.start()

    async def run() -> None:
        async with connected(app) as client, another_browser(app) as stranger:
            csrf = await owner(client)
            limits = {"limits": {"login_per_ip_per_minute": 4}}
            saved = await client.patch("/api/v1/settings", headers=csrf, json=limits)
            assert saved.status_code == 200, saved.text
            app.state.hub.login_limiter.reset()
            other_process.execute("BEGIN EXCLUSIVE")
            wrong = {"password": "x"}
            answers = []
            for _ in range(3):
                page = await at_once(stranger.post("/sign-in", data=wrong))
                api = await at_once(stranger.post("/api/v1/auth/unlock", json=wrong))
                answers += [page.status_code, api.status_code]
            assert answers == [401, 401, 401, 401, 401, 429], "the limit of the owner counts"
            stranger.cookies.set("gph_session", "unknown")
            assert (await at_once(stranger.get("/api/v1/entries"))).status_code == 401
            assert (await at_once(stranger.get("/entries"))).headers["location"] == "/sign-in"

    asyncio.run(run())


def test_strangers_cannot_upload(hub: Hub) -> None:
    app = hub.start()
    read: list[str] = []

    async def endless() -> AsyncIterator[bytes]:
        read.append("a part of the upload")
        yield b"--x\r\n"

    async def run() -> None:
        async with connected(app), another_browser(app) as stranger:
            kind = {"content-type": "multipart/form-data; boundary=x"}
            for path in ("/import/propose", "/entries", "/settings", "/lock", "/logout"):
                answer = await stranger.post(path, content=endless(), headers=kind)
                assert answer.headers["location"] == "/sign-in"
            for path in ("/entries/preview-access", "/tokens/preview-access"):
                assert (await stranger.post(path, content=endless())).status_code == 401
            assert read == []
            for path in ("/sign-in", "/recover"):
                files = {"password": ("synthetic", b"x")}
                assert (await stranger.post(path, files=files)).status_code == 400

    asyncio.run(run())


@pytest.mark.parametrize("told", [True, False], ids=["with a size", "without a size"])
@pytest.mark.parametrize(
    "path", ["/sign-in", "/recover", "/api/v1/auth/unlock", "/api/v1/entries", "/deposit/x", "/mcp"]
)
def test_strangers_cannot_fill_the_memory(hub: Hub, path: str, told: bool) -> None:
    app = hub.start()
    part, sent = b"x" * (1024 * 1024), 0

    async def endless() -> AsyncIterator[bytes]:
        nonlocal sent
        while sent < 20 * len(part):
            sent += len(part)
            yield part

    async def run() -> None:
        async with connected(app), another_browser(app) as stranger:
            kind = {"content-type": "application/x-www-form-urlencoded"}
            if told:
                kind["content-length"] = str(20 * len(part))
            answer = await stranger.post(path, content=endless(), headers=kind)
            assert 400 <= answer.status_code < 500, answer.text
            if told and path != "/mcp":
                assert (answer.status_code, sent) == (413, 0)
            assert sent <= 3 * len(part)

    asyncio.run(run())


def test_owner_can_send_a_large_body_up_to_the_limit(hub: Hub) -> None:
    app = hub.start()
    limit = app.state.hub.config.max_body_bytes

    async def run() -> None:
        async with connected(app) as client:
            csrf = await owner(client)
            for size, status in ((limit // 4, 400), (limit + 1, 413)):
                answer = await client.post("/api/v1/entries", headers=csrf, content=b"x" * size)
                assert answer.status_code == status, answer.text

    asyncio.run(run())


# ---- 7. an owner action belongs to its session ---------------------------------------


# Every route that asks for a session, with a body that would be accepted or nearly so.
ENTRY, SSH, TOKEN = "{entry}", "{ssh}", "{token}"
OWNER_ROUTES: dict[str, Any] = {
    "GET /api/v1/entry-types": None,  # public text, needs nothing from the vault
    "GET /api/v1/entries": {},
    "POST /api/v1/entries": {"name": "Stolen", "entry_type": "other", "fields": []},
    "GET /api/v1/entries/{entry_id}": {},
    "PATCH /api/v1/entries/{entry_id}": {"expected_revision": 1, "description": "stolen"},
    "POST /api/v1/entries/{entry_id}/retire": {"expected_revision": 1},
    "POST /api/v1/entries/{entry_id}/delete": {"expected_revision": 1, "confirm_name": "Stolen"},
    "POST /api/v1/entries/{entry_id}/reveal": {"field": "token"},
    "GET /api/v1/entries/{entry_id}/versions": {},
    "POST /api/v1/entries/{entry_id}/versions/restore": {
        "expected_revision": 2, "field_label": "token", "version": 1,
    },
    "POST /api/v1/entries/{entry_id}/ssh/generate-key": {"expected_revision": 1},
    "POST /api/v1/entries/{entry_id}/ssh/import-key": {
        "expected_revision": 1, "private_key": "x",
    },
    "POST /api/v1/entries/{entry_id}/ssh/test-connection": {},
    "GET /api/v1/entries/{entry_id}/ssh/host-key": {},
    "POST /api/v1/entries/{entry_id}/ssh/accept-host-key": {},
    "PATCH /api/v1/entries/{entry_id}/api-settings": {
        "expected_revision": 1, "allow_writes": True,
    },
    "PATCH /api/v1/entries/{entry_id}/ssh-settings": {
        "expected_revision": 1, "allow_sudo": True,
    },
    "POST /api/v1/entries/{entry_id}/api-call": {"method": "POST", "body": "x"},
    "POST /api/v1/entries/{entry_id}/ssh-run": {"command": "synthetic"},
    "GET /api/v1/tokens": {},
    "POST /api/v1/tokens": {"name": "stolen", "entry_scope": "all_active"},
    "GET /api/v1/tokens/{token_id}": {},
    "PATCH /api/v1/tokens/{token_id}/grants": {"grants": {"rotate_secret": True}},
    "PATCH /api/v1/tokens/{token_id}/expiry": {"expires_in_days": 30},
    "PATCH /api/v1/tokens/{token_id}/name": {"name": "stolen"},
    "PATCH /api/v1/tokens/{token_id}/entries": {"entry_scope": "all_active"},
    "POST /api/v1/tokens/{token_id}/revoke": {},
    "GET /api/v1/approvals": {},
    "POST /api/v1/approvals/{approval_id}/allow": {},
    "POST /api/v1/approvals/{approval_id}/refuse": {},
    "GET /api/v1/retirement-requests": {},
    "GET /api/v1/retirement-requests/{request_id}": {},
    "POST /api/v1/retirement-requests/{request_id}/decide": {"approve": True},
    "POST /api/v1/retirement-requests/{request_id}/approve": {"approve": True},
    "POST /api/v1/retirement-requests/{request_id}/reject": {"approve": False},
    "GET /api/v1/activity": {},
    "GET /api/v1/settings": {},
    "PATCH /api/v1/settings": {"key_file_enabled": True, "key_file_path": "{stolen}"},
    "GET /api/v1/backup": {},
    "POST /api/v1/backup/now": {"confirm_folder": True},
    "POST /api/v1/import/propose": {"directory": "{folder}"},
    "POST /api/v1/import/{import_id}/confirm": {"confirm": True},
    "POST /api/v1/auth/reauth": {"password": PASSWORD},
    "POST /api/v1/auth/logout": {},
    "POST /api/v1/auth/change-password": {"old_password": PASSWORD, "new_password": "stolen"},
    "GET /entries": {},
    "POST /entries": {
        "entry_type": "other", "name": "Stolen", "modes": "hub",
        "custom_label": "stolen", "custom_value": "stolen",
    },
    "GET /entries/new": {},
    "GET /entries/{entry_id}": {},
    "GET /entries/{entry_id}/edit": {},
    "POST /entries/{entry_id}/edit": {"expected_revision": "1", "name": "Stolen"},
    "GET /entries/{entry_id}/duplicate": {},
    "POST /entries/{entry_id}/retire": {"expected_revision": "1"},
    "POST /entries/{entry_id}/reactivate": {"expected_revision": "1"},
    "GET /entries/{entry_id}/delete": {},
    "POST /entries/{entry_id}/name": {"expected_revision": "1", "name": "Stolen"},
    "POST /entries/{entry_id}/description": {"expected_revision": "1", "description": "stolen"},
    "POST /entries/{entry_id}/access": {"expected_revision": "1", "who": "all", "modes": "hub"},
    "POST /entries/{entry_id}/details": {"expected_revision": "1", "usage_notes": "stolen"},
    "POST /entries/{entry_id}/secret": {
        "expected_revision": "1", "field": "token", "value": "stolen",
    },
    "POST /entries/{entry_id}/secret/add": {
        "expected_revision": "1", "label": "stolen", "value": "stolen",
    },
    "POST /entries/preview-access": {"token_scope": "all_active", "modes": ["hub"],
                                     "entry_type": "other"},
    "POST /tokens/preview-access": {"entry_scope": "all_active"},
    "GET /tokens": {},
    "POST /tokens": {"name": "stolen", "entry_scope": "all_active"},
    "POST /tokens/{token_id}/grants": {"scope": "rotate_secret", "action": "grant"},
    "POST /tokens/{token_id}/expiry": {"expires_in_days": "30"},
    "GET /tokens/{token_id}": {},
    "POST /tokens/{token_id}/name": {"name": "stolen"},
    "POST /tokens/{token_id}/entries": {"entry_scope": "all_active"},
    "POST /tokens/{token_id}/revoke": {},
    "GET /approvals": {},
    "POST /approvals/{approval_id}/allow": {},
    "POST /approvals/{approval_id}/refuse": {},
    "GET /retirement-requests": {},
    "POST /retirement-requests/{request_id}/approve": {},
    "POST /retirement-requests/{request_id}/reject": {},
    "GET /activity": {},
    "GET /settings": {},
    "GET /settings/retired": {},
    "POST /settings": {
        "server_instructions": "stolen", "link_lifetime_seconds": "60",
        "key_file_submitted": "1", "key_file_enabled": "1", "key_file_path": "{stolen}",
    },
    "POST /settings/backup-now": {},
    "GET /settings/ca-certificate": None,  # a public certificate
    "GET /import": None,  # an empty form
    "POST /import/propose": {"directory": "{folder}"},
    "POST /import/{import_id}/confirm": {"confirm": "1", "type_0": "other"},
    "POST /logout": {},
}
# They need no session, check it at once from memory, or check it again at the last moment.
OTHER_ROUTES = {
    "GET /", "GET /static/{filename:path}", "GET /help", "GET /setup", "POST /setup",
    "GET /sign-in", "POST /sign-in", "GET /recover", "POST /recover", "POST /lock",
    "GET /healthz", "GET /t/{token}", "POST /deposit/{ticket}", "/mcp",
    "GET /api/v1/bootstrap/status", "POST /api/v1/bootstrap", "POST /api/v1/auth/unlock",
    "GET /api/v1/auth/status", "POST /api/v1/auth/lock", "POST /api/v1/auth/recover",
    "POST /api/v1/backup/restore",
}


def all_routes(app: Any) -> set[str]:
    found: set[str] = set()

    def walk(routes: Any, prefix: str) -> None:
        for route in routes:
            inner = getattr(route, "original_router", None)
            if inner is not None:
                walk(inner.routes, prefix + route.include_context.prefix)
            else:
                methods = sorted(set(route.methods or ()) - {"HEAD"}) or [""]
                found.update(f"{method} {prefix}{route.path}".strip() for method in methods)

    walk(app.routes, "")
    return found


@pytest.mark.parametrize("meanwhile", ["lock", "recovery", "restore", "logout"])
def test_no_request_of_a_dead_session_does_anything(
    hub: Hub, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, hang: Hang, meanwhile: str
) -> None:
    """Each request passes the session check and then waits. Meanwhile the session ends,
    and the owner signs in again. After that, not one of them may read or change anything."""
    remote = Remote(hub, monkeypatch, "finished")
    folder, backups = tmp_path / "import", tmp_path / "backups"
    stolen = tmp_path / "stolen" / "hub.key"
    for new in (folder, backups, stolen.parent):
        new.mkdir()
    (folder / "synthetic.env").write_text("SYNTHETIC_TOKEN=synthetic value\n")
    monkeypatch.setenv("GPH_BACKUP_DIR", str(backups))
    app = hub.start()
    assert all_routes(app) == set(OWNER_ROUTES) | OTHER_ROUTES, "a new route: sort it in"
    state = app.state.hub
    state.backups.start = lambda: None  # only the requests may write a backup
    vault = app.state.vault
    grants = ["request_retirement"]
    token, _ = vault.create_token("synthetic writer", entry_scope="all_active", grants=grants)
    asked = state.maintenance.request_retirement(
        token=token, entry_ref=hub.entry.id, reason=None, source_ip=None
    )
    # A use that really waits for the owner: a dead session must not allow or refuse it.
    ask = [{"label": ASK_FIRST_FIELD, "kind": "plain", "value": "true"}]
    asks_first = vault.create_entry(name="Asks first", entry_type="other", fields=ask)
    with pytest.raises(ApprovalRequiredError):
        state.approvals.require(
            token=token, entry=asks_first, tool="use_secret", params={}, summary="synthetic"
        )
    [waits] = state.approvals.waiting()
    data = vault.create_backup()
    proposal = ImportProposal(name="Stolen", entry_type="other", description="", fields={})
    state.import_proposals["synthetic"] = ([proposal], time.time())
    binds, checked = SessionService.bind, 0
    released = asyncio.Event()
    real_owner = api_deps_module._owner

    def bind(self: SessionService, record: Any) -> None:
        """For the website, which checks in the thread of the route."""
        nonlocal checked
        binds(self, record)
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            checked += 1
            hang()

    async def owner_dependency(request: Any, **needs: bool) -> Any:
        """For the API, which checks before the route gets its place."""
        nonlocal checked
        context = await real_owner(request, **needs)
        checked += 1
        await released.wait()
        return context

    def send(client: httpx2.AsyncClient, name: str, csrf: dict[str, str]) -> Any:
        method, path = name.split(" ")
        kind = SSH if "ssh" in path else ENTRY
        for part, value in (
            ("{entry_id}", kind), ("{token_id}", token.id), ("{request_id}", asked.id),
            ("{approval_id}", waits.id),
            ("{import_id}", "synthetic"), (ENTRY, hub.entry.id), (SSH, remote.ssh_entry.id),
        ):
            path = path.replace(part, value)
        if "api-call" in path:
            path = path.replace(hub.entry.id, remote.api_entry.id)
        text = json.dumps(OWNER_ROUTES[name] or {})
        text = text.replace("{stolen}", str(stolen)).replace("{folder}", str(folder))
        body = json.loads(text)
        if method == "GET":
            return client.get(path)
        if path.startswith("/api/") or path.endswith("preview-access"):
            return client.request(method, path, headers=csrf, json=body)
        return client.request(method, path, data={"csrf_token": csrf["X-CSRF-Token"], **body})

    async def run() -> None:
        async with connected(app) as client, another_browser(app) as later:
            csrf = await owner(client)
            names = [name for name, body in OWNER_ROUTES.items() if body is not None]
            names.remove("POST /logout")
            names.remove("POST /api/v1/auth/logout")
            monkeypatch.setattr(SessionService, "bind", bind)
            monkeypatch.setattr(api_deps_module, "_owner", owner_dependency)
            calls = {name: asyncio.create_task(send(client, name, csrf)) for name in names}
            await until(lambda: checked >= len(names))
            monkeypatch.setattr(SessionService, "bind", binds)
            monkeypatch.setattr(api_deps_module, "_owner", real_owner)
            password = PASSWORD
            if meanwhile == "lock":
                await press_lock(client, API, csrf)
            elif meanwhile == "logout":
                answer = await client.post("/api/v1/auth/logout", headers=csrf)
                assert answer.status_code == 200
            elif meanwhile == "recovery":
                password = NEW_PASSWORD
                body = {"recovery_key": hub.recovery_key, "new_password": password}
                assert (await client.post("/api/v1/auth/recover", json=body)).status_code == 200
            else:
                headers = {"X-Backup-Password": PASSWORD, "X-Backup-Confirm": "1", **csrf}
                answer = await client.post("/api/v1/backup/restore", content=data, headers=headers)
                assert answer.status_code == 200, answer.text
            await owner(later, password)
            before = app.state.vault._require_unlocked().dump_tables()
            hang.end()
            released.set()
            for name, call in calls.items():
                answer = await asyncio.wait_for(call, 20)
                if "Another backup is running" in answer.text:
                    continue  # the two backup routes meet each other here
                assert answer.status_code == 423, f"{name}: {answer.text[-900:]}"
                for value in (CANARY, "Synthetic API", hub.key_hex):
                    assert value not in answer.text, f"{name} read from the vault"
                assert re.search(r"gph_[\w-]{20}", answer.text) is None, f"{name} made a token"
            assert app.state.vault._require_unlocked().dump_tables() == before
            assert remote.reached == 0 and not stolen.exists()
            assert not list(backups.iterdir())

    asyncio.run(run())


def test_key_file_change_of_a_dead_session_that_waited(
    hub: Hub, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, hang: Hang
) -> None:
    app = hub.start()
    paths = [tmp_path / name for name in ("first.key", "second.key")]
    lock_asked = threading.Event()

    class Noted:
        """Says when the second change waits for the first one."""

        def __init__(self, real: Any) -> None:
            self._real = real

        def acquire(self, **kwargs: Any) -> bool:
            if hang.reached:
                lock_asked.set()
            return bool(self._real.acquire(**kwargs))

        def release(self) -> None:
            self._real.release()

    monkeypatch.setattr(vault_module, "_KEY_FILE_LOCK", Noted(vault_module._KEY_FILE_LOCK))

    async def run() -> None:
        async with connected(app) as client, another_browser(app) as later:
            csrf = await owner(client)
            with monkeypatch.context() as patched:
                patched.setattr(vault_module, "write_key_file", hang.before(write_key_file))
                calls = []
                for number, path in enumerate(paths):
                    body = {"key_file_enabled": True, "key_file_path": str(path)}
                    send = client.patch("/api/v1/settings", headers=csrf, json=body)
                    calls.append(asyncio.create_task(send))
                    await until(lambda: hang.reached == 1)
                    if number:
                        await until(lock_asked.is_set)
                body = {"recovery_key": hub.recovery_key, "new_password": NEW_PASSWORD}
                await at_once(client.post("/api/v1/auth/recover", json=body))
                await owner(later, NEW_PASSWORD)
                hang.end()
                assert [(await call).status_code for call in calls] == [400, 423]
            assert files_with_the_key(hub) == {str(hub.key_file)}

    asyncio.run(run())


@pytest.mark.parametrize("meanwhile", ["lock", "revoke"])
def test_command_is_not_sent_if_its_right_ends_during_the_connect(
    hub: Hub, monkeypatch: pytest.MonkeyPatch, meanwhile: str
) -> None:
    remote = Remote(hub, monkeypatch, "finished")
    vault = hub.start().state.vault
    token = vault.verify_token(hub.agent_token)

    async def connect(engine: SshEngine, entry: Any, **kwargs: Any) -> Any:
        if meanwhile == "revoke":
            vault.revoke_token(token.id)
        else:
            vault.lock()
        return remote, "synthetic host key", "SHA256:synthetic", True

    monkeypatch.setattr(SshEngine, "_connect", connect)
    with pytest.raises(HubError) as refused:
        asyncio.run(SshEngine(vault).ssh_run(remote.ssh_entry.id, "synthetic", token=token))
    assert refused.value.code == ("TOKEN_INVALID" if meanwhile == "revoke" else "HUB_LOCKED")
    assert remote.reached == 0


@pytest.mark.parametrize("meanwhile", ["lock", "revoke"])
def test_api_call_is_not_sent_if_its_right_ends_while_it_is_prepared(
    hub: Hub, monkeypatch: pytest.MonkeyPatch, meanwhile: str
) -> None:
    remote = Remote(hub, monkeypatch, "finished")
    vault = hub.start().state.vault
    token = vault.verify_token(hub.agent_token)

    def client(**kwargs: Any) -> Any:
        if meanwhile == "revoke":
            vault.revoke_token(token.id)
        else:
            vault.lock()
        return HttpClient(transport=httpx.MockTransport(remote.http), **kwargs)

    monkeypatch.setattr("password_hub.api_call.httpx.AsyncClient", client)
    with pytest.raises(HubError) as refused:
        asyncio.run(ApiCallEngine(vault).call_api(remote.api_entry.id, token=token))
    assert refused.value.code == ("TOKEN_INVALID" if meanwhile == "revoke" else "HUB_LOCKED")
    assert remote.reached == 0


def test_action_that_ran_is_recorded_in_the_vault_that_is_open_again(
    hub: Hub, monkeypatch: pytest.MonkeyPatch
) -> None:
    remote = Remote(hub, monkeypatch, "finished")
    app = hub.start()
    arrived, answer_now = asyncio.Event(), asyncio.Event()

    async def slow(request: httpx.Request) -> httpx.Response:
        arrived.set()
        await answer_now.wait()
        return httpx.Response(200, text="synthetic answer")

    monkeypatch.setattr(
        "password_hub.api_call.httpx.AsyncClient",
        lambda **kwargs: HttpClient(transport=httpx.MockTransport(slow), **kwargs),
    )

    async def run() -> None:
        async with connected(app) as client:
            csrf = await owner(client)
            path = f"/api/v1/entries/{remote.api_entry.id}/api-call"
            call = asyncio.create_task(client.post(path, headers=csrf, json={"method": "POST"}))
            await asyncio.wait_for(arrived.wait(), 10)
            await press_lock(client, API, csrf)
            await owner(client)
            answer_now.set()
            assert (await call).status_code == 200

    asyncio.run(run())
    rows = [event for event in app.state.vault.list_activity() if event.action == "call_api"]
    assert [row.outcome for row in rows] == ["ok"]


# ---- 8. a token that was revoked -----------------------------------------------------


@pytest.mark.parametrize("end", ["revoked", "ended"])
@pytest.mark.parametrize("action", ["call_api", "ssh_run"])
def test_token_is_checked_again_together_with_the_secret(
    hub: Hub, monkeypatch: pytest.MonkeyPatch, action: str, end: str
) -> None:
    remote = Remote(hub, monkeypatch, "finished")
    vault = hub.start().state.vault
    token = vault.verify_token(hub.agent_token)
    if end == "revoked":
        vault.revoke_token(token.id)
    else:
        vault._require_unlocked().execute(
            "UPDATE agent_tokens SET expires_at = '2020-01-01T00:00:00+00:00'"
        )
    call: Any
    if action == "call_api":
        call = ApiCallEngine(vault).call_api(remote.api_entry.id, token=token, method="POST")
    else:
        call = SshEngine(vault).ssh_run(remote.ssh_entry.id, "synthetic", token=token)
    with pytest.raises(TokenError):
        asyncio.run(call)
    assert remote.reached == 0


def test_nobody_can_revoke_between_the_check_and_the_read(
    hub: Hub, monkeypatch: pytest.MonkeyPatch
) -> None:
    vault = hub.start().state.vault
    db = vault._require_unlocked()
    free: list[bool] = []

    def noted(real: Callable[..., Any]) -> Callable[..., Any]:
        def probe() -> None:
            free.append(db._lock.acquire(blocking=False))
            if free[-1]:
                db._lock.release()

        def call(*args: Any, **kwargs: Any) -> Any:
            result = real(*args, **kwargs)
            thread = threading.Thread(target=probe)
            thread.start()
            thread.join()
            return result

        return call

    monkeypatch.setattr(Vault, "_authenticate_agent", noted(Vault._authenticate_agent))
    vault.agent_search(hub.agent_token, "synthetic")
    vault.agent_get_entry(hub.agent_token, hub.entry.id)
    assert free == [False, False]


def test_no_deposit_for_a_token_that_was_just_revoked(
    hub: Hub, monkeypatch: pytest.MonkeyPatch
) -> None:
    vault = hub.start().state.vault
    token, _ = vault.create_token("writer", entry_scope="all_active", grants=["create_entry"])
    real = MaintenanceService._deposit_ttl

    def revoked_meanwhile(self: MaintenanceService) -> int:
        vault.revoke_token(token.id)
        return real(self)

    monkeypatch.setattr(MaintenanceService, "_deposit_ttl", revoked_meanwhile)
    with pytest.raises(TokenError):
        vault.maintenance.issue_deposit(
            token=token, action="create_entry", source_ip=None, entry_type="other",
            metadata={"name": "New"},
        )
    assert vault._require_unlocked().query("SELECT * FROM mcp_deposits") == []


# ---- 9. sign-in beside a restore -----------------------------------------------------


@pytest.mark.parametrize("end", [None, BackupError("synthetic"), OSError("synthetic")])
def test_sign_in_during_and_after_a_restore(
    hub: Hub, monkeypatch: pytest.MonkeyPatch, end: Any
) -> None:
    app = hub.start()
    old = app.state.vault
    data = old.create_backup()

    def sign_in_meanwhile(*args: Any, **kwargs: Any) -> Any:
        with pytest.raises(HubLockedError):
            old.unlock(PASSWORD)  # would open the files that are replaced now
        if end is not None:
            raise end
        return commit_restore(*args, **kwargs)

    monkeypatch.setattr(owner_api_module, "commit_restore", sign_in_meanwhile)
    client = quiet_browser(app)
    headers = {"X-Backup-Password": PASSWORD, "X-Backup-Confirm": "1", **sign_in(client)}
    answer = client.post("/api/v1/backup/restore", content=data, headers=headers)
    assert (answer.status_code == 200) is (end is None), answer.text
    assert old.locked and app.state.vault is not old
    again = browser(app)
    sign_in(again)
    assert again.get("/api/v1/entries").status_code == 200


# ---- 10. turning the key file off ----------------------------------------------------


@pytest.mark.parametrize("change", ["turn on", "move"])
def test_turning_the_key_file_off_never_waits_for_another_change(
    hub: Hub, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, hang: Hang, change: str
) -> None:
    app = hub.start()
    vault = app.state.vault
    if change == "turn on":
        vault.set_key_file_enabled(False)
    target = tmp_path / "elsewhere.key"
    off = {"key_file_enabled": False}

    async def run() -> None:
        async with connected(app) as client:
            csrf = await owner(client)
            with monkeypatch.context() as patched:
                patched.setattr(vault_module, "write_key_file", hang.before(write_key_file))
                patched.setattr(vault_module, "KEY_FILE_WAIT_SECONDS", 0)
                on = {"key_file_enabled": True, "key_file_path": str(target)}
                slow = asyncio.create_task(
                    client.patch("/api/v1/settings", headers=csrf, json=on)
                )
                await until(lambda: hang.reached == 1)
                answer = await at_once(client.patch("/api/v1/settings", headers=csrf, json=off))
                assert answer.status_code == 400
                assert "Automatic opening is off, but a key file can still be at" in answer.text
                assert all(path in answer.text for path in vault.key_file_setting().values())
                assert "key_file_enabled" not in vault.key_file_setting()
                hang.end()
                assert (await slow).status_code == 400
            assert "key_file_enabled" not in vault.key_file_setting(), "turned on again"
            assert not target.exists()
            assert files_with_the_key(hub) <= set(vault.key_file_setting().values())
            answer = await client.patch("/api/v1/settings", headers=csrf, json=off)
            assert answer.status_code == 200, answer.text
            assert files_with_the_key(hub) == set() and vault.key_file_setting() == {}

    asyncio.run(run())


def test_full_disk_never_says_that_the_key_file_is_off(hub: Hub) -> None:
    app = hub.start()
    client = browser(app)
    csrf = sign_in(client)
    disk = Disk(app.state.vault, sqlcipher3.SQLITE_FULL, "commit")
    off = {"key_file_enabled": False}
    answer = client.patch("/api/v1/settings", headers=csrf, json=off)
    assert (answer.status_code, answer.json()["error"]["code"]) == (507, "DISK_FULL")
    assert "is off" not in answer.text
    disk.works_again()
    assert app.state.vault.key_file_setting()["key_file_enabled"] == "1"
    assert hub.key_file.exists() and not hub.start().state.vault.locked


def test_check_of_the_key_file_folder_has_the_lock_of_the_change(
    hub: Hub, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("GPH_BACKUP_DIR", str(tmp_path / "backups"))
    app = hub.start()
    free: list[bool] = []

    def probe() -> None:
        free.append(vault_module._KEY_FILE_LOCK.acquire(blocking=False))

    def overlaps(*args: Any) -> bool:
        thread = threading.Thread(target=probe)
        thread.start()
        thread.join()
        return False

    monkeypatch.setattr(owner_api_module, "overlaps", overlaps)
    owner_api_module.save_key_file_setting(app.state.hub, True, str(hub.key_file))
    assert free == [False]


# ---- 11. the text of the owner -------------------------------------------------------


def test_instructions_belong_to_the_request(hub: Hub, monkeypatch: pytest.MonkeyPatch) -> None:
    app = hub.start()
    app.state.settings.update(server_instructions="SYNTHETIC OWNER TEXT")
    real = Vault.verify_token

    def busy_for_one(self: Vault, raw_token: str, **kwargs: Any) -> AgentToken:
        if raw_token == "not checked":
            raise DatabaseBusyError()
        return real(self, raw_token, **kwargs)

    monkeypatch.setattr(Vault, "verify_token", busy_for_one)
    manager = app.state.mcp_session_manager
    handle = manager.handle_request
    both_checked = asyncio.Barrier(2)

    async def after_both_checks(*args: Any) -> None:
        await both_checked.wait()
        await handle(*args)

    monkeypatch.setattr(manager, "handle_request", after_both_checks)

    async def text_for(client: httpx2.AsyncClient, token: str) -> str:
        params = {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "synthetic", "version": "1"},
        }
        answer = await Agent(client, token)._post("initialize", params)
        return str(answer.json()["result"]["instructions"])

    async def run() -> None:
        async with connected(app) as client:
            for order in ([hub.agent_token, "not checked"], ["not checked", hub.agent_token]):
                texts = await asyncio.gather(*(text_for(client, token) for token in order))
                expected = {hub.agent_token: "SYNTHETIC OWNER TEXT"}
                assert texts == [
                    expected.get(token, DEFAULT_SERVER_INSTRUCTIONS) for token in order
                ]

    asyncio.run(run())


# ---- 12. small guards ----------------------------------------------------------------


def test_active_owner_can_lock_long_after_the_sign_in(hub: Hub) -> None:
    app = hub.start()
    sessions = app.state.hub.sessions
    client = browser(app)
    csrf = sign_in(client)
    clock = sessions._clock
    for minutes in (20, 40, 60):
        sessions._clock = lambda minutes=minutes: clock() + timedelta(minutes=minutes)
        assert client.get("/api/v1/entries").status_code == 200
        assert client.get("/sign-in").headers["location"] == "/entries"
    assert client.post("/api/v1/auth/lock", headers=csrf).status_code == 200
    assert app.state.vault.locked


def test_memory_holds_only_sessions_of_the_open_vault(hub: Hub) -> None:
    app = hub.start()
    vault, sessions = app.state.vault, app.state.hub.sessions
    client = browser(app)
    csrf = sign_in(client)

    def waits_for_lock() -> None:
        sessions.bind(sessions.verify(client.cookies["gph_session"]))
        assert vault.list_entries()
        vault.lock()
        vault.unlock(PASSWORD)  # no new session yet
        with pytest.raises(HubLockedError):
            vault.list_entries()

    contextvars.copy_context().run(waits_for_lock)
    assert vault.list_entries()
    assert client.post("/api/v1/auth/lock", headers=csrf).status_code == 401
    assert client.get("/").headers["location"] == "/sign-in"
    assert not vault.locked and len(sessions._known) == 1
    sign_in(browser(app))
    sign_in(browser(app))
    assert len(sessions._known) == 2, "the dead session is still in memory"


def test_no_new_step_begins_while_lock_waits_for_the_connection(hub: Hub) -> None:
    db = hub.vault()._require_unlocked()
    thread = threading.Thread(target=db.close)
    with db.use():
        thread.start()
        while not db._wait.closing:
            time.sleep(0.001)
        with pytest.raises(HubLockedError):
            db.query("SELECT 1")
    thread.join()


@pytest.mark.parametrize("end", ["logout", "idle"])
def test_session_that_ended_never_comes_back_on_a_full_disk(hub: Hub, end: str) -> None:
    app = hub.start()
    sessions = app.state.hub.sessions
    client = browser(app)
    csrf = sign_in(client)
    disk = Disk(app.state.vault, sqlcipher3.SQLITE_FULL, "commit")
    assert client.get("/entries").status_code == 200
    clock = sessions._clock
    if end == "logout":
        disk.works_again()
        assert client.post("/api/v1/auth/logout", headers=csrf).status_code == 200
        Disk(app.state.vault, sqlcipher3.SQLITE_FULL, "commit")
    else:
        sessions._clock = lambda: clock() + timedelta(minutes=31)
    cookies = dict(client.cookies) or {}
    for _ in range(2):
        assert browser(app, cookies).get("/api/v1/entries").status_code == 401
        sessions._clock = clock  # also if the clock jumps back
