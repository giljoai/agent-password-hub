"""Agent tokens that end by themselves: every way in, with a clock that the test sets.

``fixtures/schema_7.zip`` holds a vault and a backup that the last release with schema
version 7 wrote itself, with synthetic data only: the test's password and three tokens
in ``facts.json`` open nothing else. It was made once by running that release; to replace
it, make a vault with the same names and tokens in a checkout of schema version 7.
"""

from __future__ import annotations

import asyncio
import base64
import json
import re
import socket
import threading
import zipfile
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import test_automatic_open as automatic
import test_website as website
from fastapi.testclient import TestClient
from playwright.sync_api import Browser, Page, expect
from test_automatic_open import PASSWORD, Hub, Lines, sign_in
from test_recovery_and_restart_gaps import REMOTE_OUTPUT, Remote, logged_by, quiet_browser
from test_website import _ServerThread

from password_hub import Vault, crypto, db, fetch_links, maintenance
from password_hub.activity import ActivityLog
from password_hub.backup import BACKUP_AAD
from password_hub.db import Database, connect_encrypted
from password_hub.errors import (
    ConflictError,
    DatabaseBusyError,
    HubError,
    LinkGoneError,
    TokenEndedError,
    TokenError,
    ValidationError,
)
from password_hub.keyring import Keyring
from password_hub.settings import SettingsService
from password_hub.tokens import (
    decision_from_rows,
    ends_soon,
    entry_access_decision,
    live_token,
    token_state,
)

hub = automatic.hub
hub_log = automatic.hub_log
browser = website.browser

SECOND, DAY = timedelta(seconds=1), timedelta(days=1)
ENDED = "This agent token has ended. Stop and ask the owner to extend it"
GRANTS = ["create_entry", "update_entry_metadata", "rotate_secret", "request_retirement"]
NEW_VALUE = "SYNTH_CANARY_NEW_VALUE_7d20"


class Clock:
    """The time for tokens, links, deposits and activity. Owner sessions keep real time."""

    def __init__(self) -> None:
        self.time = datetime.now(UTC)

    def install(self, monkeypatch: pytest.MonkeyPatch) -> None:
        clock = self

        class Fake(datetime):
            @classmethod
            def now(cls, tz: Any = None) -> datetime:  # type: ignore[override]
                return clock.time.astimezone(tz)

        for module in (db, fetch_links, maintenance):
            monkeypatch.setattr(module, "datetime", Fake)


@pytest.fixture()
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    created = Clock()
    created.install(monkeypatch)
    return created


# ---- every way in, one second before the end, at the end and after it ------------


class World:
    """A running hub with one token of 30 days, an owner and a connected agent."""

    def __init__(self, hub: Hub, client: TestClient, remote: Remote, clock: Clock) -> None:
        self.hub, self.client, self.remote, self.clock = hub, client, remote, clock
        self.vault: Vault = client.app.state.vault  # type: ignore[attr-defined]
        self.services = client.app.state.hub  # type: ignore[attr-defined]
        self.entry = self.vault.create_entry(
            name="Synthetic both",
            entry_type="api_key_or_token",
            allowed_modes={"hub", "fetch"},
            fields=[
                {"label": "service", "kind": "plain", "value": "Synthetic"},
                {"label": "base_url", "kind": "plain", "value": "https://api.example.test"},
                {"label": "token", "kind": "secret", "value": "synthetic value"},
            ],
        )
        self.token, self.raw = self.vault.create_token(
            "synthetic ending", entry_scope="all_active", grants=GRANTS, expires_in_days=30
        )
        assert self.token.expires_at is not None
        self.end = datetime.fromisoformat(self.token.expires_at)
        self.owner = sign_in(client)
        self.session = ""
        self.session = self.post("initialize", {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "synthetic", "version": "1"},
        }).headers["mcp-session-id"]

    def post(self, method: str, params: dict[str, Any], raw: str | None = None) -> Any:
        headers = {
            "authorization": f"Bearer {raw or self.raw}",
            "accept": "application/json, text/event-stream",
            "mcp-protocol-version": "2025-06-18",
        }
        if self.session and method != "initialize":
            headers["mcp-session-id"] = self.session
        return self.client.post("/mcp", headers=headers, json={
            "jsonrpc": "2.0", "id": 1, "method": method, "params": params,
        })

    def tool(self, name: str) -> Any:
        return self.post("tools/call", {"name": name, "arguments": TOOLS[name][0]})

    def deposit(self, action: str) -> Callable[[], Any]:
        """A ticket from shortly before the end, and its use."""
        body: dict[str, Any] = {"value": NEW_VALUE}
        wanted: dict[str, Any] = {
            "entry_ref": self.entry.id, "target_field": "token", "expected_revision": 1,
        }
        if action == "create_entry":
            new = {"base_url": "https://api.example.test", "token": NEW_VALUE}
            body = {"fields": [{"label": k, "value": v} for k, v in new.items()]}
            wanted = {
                "entry_type": "api_key_or_token", "metadata": {"name": "Deposited"},
                "fields": [{"label": k} for k in new],
            }
        issued = self.services.maintenance.issue_deposit(
            token=self.token, action=action, source_ip="127.0.0.1", **wanted
        )
        return lambda: self.client.post(issued.path, json=body)

    def link(self) -> Callable[[], Any]:
        issued = self.services.fetch_links.issue(
            entry_id=self.entry.id, field_label="token", token_id=self.token.id,
            source_ip="127.0.0.1",
        )
        return lambda: self.client.get(issued.path)

    def retirement(self) -> Callable[[], Any]:
        """The owner approves what the token asked for."""
        asked = self.services.maintenance.request_retirement(
            token=self.token, entry_ref=self.entry.id
        )
        path = f"/api/v1/retirement-requests/{asked.id}/approve"
        return lambda: self.client.post(path, headers=self.owner, json={"approve": True})

    def records(self, action: str) -> list[Any]:
        return [e for e in self.vault.list_activity(limit=1000) if e.action == action]

    def tables(self) -> dict[str, Any]:
        """Everything that a refused token must not change."""
        tables = self.vault._require_unlocked().dump_tables()
        return {name: tables[name] for name in ("entries", "fields", "agent_tokens")}


@pytest.fixture()
def world(hub: Hub, monkeypatch: pytest.MonkeyPatch, clock: Clock) -> Iterator[World]:
    remote = Remote(hub, monkeypatch, "finished")
    app = hub.start()
    client = TestClient(app, client=("127.0.0.1", 55000), raise_server_exceptions=False)
    with client:
        yield World(hub, client, remote, clock)


# Each tool with arguments, and what its answer contains if the token works.
TOOLS: dict[str, tuple[dict[str, Any], str]] = {
    "search": ({"query": "synthetic"}, "Synthetic both"),
    "get_entry": ({"entry": "Synthetic both"}, "how_to_use"),
    "use_secret": ({"entry": "Synthetic both", "field": "token", "shell": "bash"}, "/t/"),
    "run_with_secret": ({"entry": "Synthetic both", "command": "true", "shell": "bash"}, "/t/"),
    "call_api": ({"entry": "Synthetic write API"}, REMOTE_OUTPUT),
    "ssh_run": ({"entry": "Synthetic SSH", "command": "synthetic"}, REMOTE_OUTPUT),
    "create_entry": ({"entry_type": "api_key_or_token", "metadata": {"name": "New"}}, "/deposit/"),
    "update_entry_metadata": ({"entry": "Synthetic both", "expected_revision": 1,
                               "metadata": {"description": "new"}}, "updated_at"),
    "rotate_secret": ({"entry": "Synthetic both", "field": "token",
                       "expected_revision": 1}, "/deposit/"),
    "request_retirement": ({"entry": "Synthetic both"}, "owner_decision_required"),
}

Act = Callable[[], Any]
WAYS_IN: dict[str, tuple[Callable[[World], Act], str, tuple[int, str]]] = {
    "connect": (
        lambda w: lambda: w.post("initialize", {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "synthetic", "version": "1"},
        }),
        "giljo_aph", (401, "TOKEN_INVALID"),
    ),
    "list the tools": (
        lambda w: lambda: w.post("tools/list", {}), "use_secret", (401, "TOKEN_INVALID")
    ),
    **{
        f"tool {name}": (
            lambda w, name=name: lambda: w.tool(name),
            marker, (401, "TOKEN_INVALID"),
        )
        for name, (_arguments, marker) in TOOLS.items()
    },
    "one-time link": (World.link, "synthetic value", (410, "")),
    "deposit rotate_secret": (
        lambda w: w.deposit("rotate_secret"), '"ok": true', (410, "DEPOSIT_GONE")
    ),
    "deposit create_entry": (
        lambda w: w.deposit("create_entry"), '"ok": true', (410, "DEPOSIT_GONE")
    ),
    "approve its retirement request": (World.retirement, "approved", (409, "CONFLICT")),
}


def code_of(answer: Any) -> str:
    return str(answer.json()["error"]["code"]) if answer.text else ""


@pytest.mark.parametrize("moment", ["second before", "at the end", "second after", "revoked"])
@pytest.mark.parametrize("way", WAYS_IN)
def test_every_way_in(world: World, way: str, moment: str) -> None:
    prepare, works, refused = WAYS_IN[way]
    world.clock.time = world.end - timedelta(seconds=20)
    act = prepare(world)
    before = world.tables()
    if moment == "revoked":
        world.vault.revoke_token(world.token.id)
        before = world.tables()
    world.clock.time = world.end + {"second before": -SECOND, "second after": SECOND}.get(
        moment, timedelta(0)
    )
    if moment == "revoked":
        world.clock.time = world.end - SECOND
    answer = act()
    if moment == "second before":
        assert answer.status_code == 200, answer.text
        assert works in answer.text
        assert not world.records("token_expired")
        return
    # An ended token gets the same status and code as a revoked one.
    assert (answer.status_code, code_of(answer)) == refused, answer.text
    assert works not in answer.text
    assert world.tables() == before
    assert world.remote.reached == 0
    ended = moment != "revoked"
    if refused[1] == "TOKEN_INVALID":
        assert (ENDED in answer.text) is ended
    expired = world.records("token_expired")
    if way != "approve its retirement request":  # that is the owner, not the agent
        assert len(expired) == int(ended)
    for event in expired:
        assert (event.outcome, event.token_name) == ("denied", "synthetic ending")
        assert event.source_address == "127.0.0.1"


def test_the_list_of_tools_is_complete(world: World) -> None:
    listed = {tool["name"] for tool in world.post("tools/list", {}).json()["result"]["tools"]}
    assert listed == set(TOOLS)


def test_unknown_token_learns_nothing_new(world: World) -> None:
    for moment in (world.end - SECOND, world.end):
        world.clock.time = moment
        answer = world.post("tools/list", {}, raw="gph_synthetic_unknown")
        assert answer.status_code == 401
        assert answer.json() == {"error": {"code": "TOKEN_INVALID", "message": "Invalid token"}}
    assert not world.records("token_expired")


# ---- the end passes between the check of the connection and the action -------------


def service_calls(world: World) -> dict[str, Callable[[], Any]]:
    maintain, token, entry = world.services.maintenance, world.token, world.entry
    return {
        "link": world.link,
        "rotate": lambda: world.deposit("rotate_secret"),
        "create": lambda: world.deposit("create_entry"),
        "edit": lambda: maintain.update_entry_metadata(
            token=token, entry_ref=entry.id, patch={"description": "new"}, expected_revision=1
        ),
        "retire": lambda: maintain.request_retirement(token=token, entry_ref=entry.id),
        "call_api": lambda: asyncio.run(world.services.api_call.call_api(entry.id, token=token)),
        "ssh_run": lambda: asyncio.run(
            world.services.ssh_ops.ssh_run("Synthetic SSH", "synthetic", token=token)
        ),
        "search": lambda: world.vault.agent_search(world.raw, "synthetic"),
        "get": lambda: world.vault.agent_get_entry(world.raw, entry.id),
    }


@pytest.mark.parametrize("call", [
    "link", "rotate", "create", "edit", "retire", "call_api", "ssh_run", "search", "get",
])
def test_token_that_ends_after_the_connection_was_checked(world: World, call: str) -> None:
    calls = service_calls(world)
    world.clock.time = world.end
    before = world.tables()
    with pytest.raises(TokenEndedError) as refused:
        calls[call]()
    assert refused.value.code == "TOKEN_INVALID" and ENDED in refused.value.message
    assert world.tables() == before and world.remote.reached == 0
    world.clock.time = world.end - SECOND
    calls[call]()


def test_end_passes_inside_the_deposit_transaction(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The first check passes, the second one does not: nothing is written."""
    world.clock.time = world.end - SECOND
    use = world.deposit("rotate_secret")
    before = world.tables()
    validate = maintenance.MaintenanceService._validate_payload_for_action

    def slow(row: Any, payload: Any) -> None:
        world.clock.time = world.end
        validate(row, payload)

    monkeypatch.setattr(
        maintenance.MaintenanceService, "_validate_payload_for_action", staticmethod(slow)
    )
    answer = use()
    assert (answer.status_code, code_of(answer)) == (410, "DEPOSIT_GONE")
    assert world.tables() == before
    assert len(world.records("token_expired")) == 1


def test_action_that_started_before_the_end_finishes_and_is_recorded(world: World) -> None:
    world.clock.time = world.end - SECOND

    def end_passes() -> None:
        world.clock.time = world.end + SECOND

    for name in ("call_api", "ssh_run"):
        world.clock.time = world.end - SECOND
        world.remote.when_reached = end_passes
        assert REMOTE_OUTPUT in world.tool(name).text
        [event] = world.records(name)
        assert (event.outcome, event.token_id) == ("ok", world.token.id)
        assert world.tool(name).status_code == 401


def test_bad_deposit_body_of_an_ended_token_says_nothing(world: World) -> None:
    world.clock.time = world.end - SECOND
    issued = world.services.maintenance.issue_deposit(
        token=world.token, action="create_entry", source_ip="127.0.0.1",
        entry_type="api_key_or_token", metadata={"name": "Other"},
    )
    world.clock.time = world.end
    answer = world.client.post(issued.path, content=b"not json")
    assert (answer.status_code, code_of(answer)) == (410, "DEPOSIT_GONE")


# ---- extend, revoke ---------------------------------------------------------------


@pytest.mark.parametrize("days", [30, 90, None])
def test_extend_also_after_the_end_keeps_the_token_value(
    world: World, days: int | None
) -> None:
    world.clock.time = world.end + 3 * DAY
    assert world.tool("search").status_code == 401
    token = world.vault.set_token_end(world.token.id, days)
    expected = None if days is None else (world.clock.time + days * DAY).isoformat()
    assert token.expires_at == expected and token.name == world.token.name
    assert "Synthetic both" in world.tool("search").text
    [event] = world.records("token_end_changed")
    assert (event.outcome, event.field) == ("ok", f"{days} days" if days else "never")
    world.clock.time += timedelta(days=days or 3650)
    assert world.tool("search").status_code == (401 if days else 200)


def test_shorter_end_counts_from_now(world: World) -> None:
    world.vault.set_token_end(world.token.id, None)
    world.clock.time += DAY
    token = world.vault.set_token_end(world.token.id, 30)
    assert token.expires_at == (world.clock.time + 30 * DAY).isoformat()


def test_extended_token_can_still_use_what_it_was_given(world: World) -> None:
    """A link or ticket that nobody tried after the end keeps its own short life."""
    world.clock.time = world.end - SECOND
    link, deposit = world.link(), world.deposit("rotate_secret")
    world.clock.time = world.end
    world.vault.set_token_end(world.token.id, 30)
    assert link().text == "synthetic value"
    assert deposit().status_code == 200


def test_refused_deposit_stays_dead_after_an_extension(world: World) -> None:
    world.clock.time = world.end - SECOND
    deposit = world.deposit("rotate_secret")
    world.clock.time = world.end
    assert deposit().status_code == 410
    world.vault.set_token_end(world.token.id, 30)
    assert deposit().status_code == 410


@pytest.mark.parametrize("days", [30, 90, None])
def test_revoked_token_never_comes_back(world: World, days: int | None) -> None:
    revoked = world.vault.revoke_token(world.token.id)
    for moment in (world.end - SECOND, world.end + SECOND):
        world.clock.time = moment
        with pytest.raises(HubError) as refused:
            world.vault.set_token_end(world.token.id, days)
        assert refused.value.code == "TOKEN_REVOKED"
        assert token_state(world.vault.get_token(world.token.id)) == "revoked"
        assert world.vault.get_token(world.token.id).expires_at == revoked.expires_at
        assert world.tool("search").status_code == 401
    assert not world.records("token_end_changed") and not world.records("token_expired")


def test_extend_and_revoke_at_the_same_moment(hub: Hub) -> None:
    vault = hub.vault()
    for _ in range(10):
        token, raw = vault.create_token("synthetic", entry_scope="all_active", expires_in_days=30)
        start = threading.Barrier(3)

        def at_once(action: Callable[[], Any], start: threading.Barrier = start) -> None:
            start.wait()
            try:
                for _ in range(5):
                    action()
            except HubError as exc:
                assert exc.code in {"TOKEN_REVOKED", "TOKEN_INVALID"}

        actions: list[Callable[[], Any]] = [
            lambda token=token: vault.set_token_end(token.id, None),  # type: ignore[misc]
            lambda token=token: vault.revoke_token(token.id),  # type: ignore[misc]
            lambda raw=raw: vault.agent_search(raw, "synthetic"),  # type: ignore[misc]
        ]
        threads = [threading.Thread(target=at_once, args=(action,)) for action in actions]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert token_state(vault.get_token(token.id)) == "revoked"
        with pytest.raises(TokenError, match="revoked"):
            vault.verify_token(raw)


@pytest.mark.parametrize("days", [0, -30, 1, 31, 365, 30.0, "30", True, "never"])
def test_other_ends_are_refused(hub: Hub, days: Any) -> None:
    vault = hub.vault()
    token, _raw = vault.create_token("synthetic")
    count = len(vault.list_tokens())
    with pytest.raises(ValidationError, match="30 days, 90 days or Never"):
        vault.create_token("other", expires_in_days=days)
    with pytest.raises(ValidationError, match="30 days, 90 days or Never"):
        vault.set_token_end(token.id, days)
    assert len(vault.list_tokens()) == count
    assert vault.get_token(token.id).expires_at is None


# ---- the rule itself ----------------------------------------------------------------


@pytest.mark.parametrize(("end", "state"), [
    (None, "active"),
    ("2030-01-01T12:00:01+00:00", "active"),
    ("2030-01-01T12:00:00+00:00", "expired"),
    ("2030-01-01T13:00:01+01:00", "active"),  # another time zone, the same rule
    ("2030-01-01T13:00:00+01:00", "expired"),
    ("2030-01-01T12:00:01", "active"),  # without a zone it is UTC
    ("not a time", "expired"),  # a damaged end never opens the hub
    ("", "expired"),
])
def test_rule(hub: Hub, clock: Clock, end: str | None, state: str) -> None:
    clock.time = datetime(2030, 1, 1, 12, tzinfo=UTC)
    vault = hub.vault()
    created, raw = vault.create_token("synthetic", entry_scope="all_active")
    vault._require_unlocked().execute(
        "UPDATE agent_tokens SET expires_at = ? WHERE id = ?", (end, created.id)
    )
    token = vault.get_token(created.id)
    assert token_state(token) == state
    with vault._require_unlocked().use() as conn:
        entry = conn.execute("SELECT * FROM entries").fetchone()
        assert decision_from_rows(conn, token, entry).in_scope is (state == "active")
        if state == "active":
            assert live_token(conn, created.id).id == created.id
            vault.verify_token(raw)
        else:
            with pytest.raises(TokenEndedError):
                live_token(conn, created.id)


def test_soon_means_seven_days(hub: Hub, clock: Clock) -> None:
    token, _raw = hub.vault().create_token("synthetic", expires_in_days=30)
    start = clock.time
    for passed, soon in ((23 * DAY - SECOND, False), (23 * DAY, True), (30 * DAY - SECOND, True),
                         (30 * DAY, False)):
        clock.time = start + passed
        assert ends_soon(token) is soon
    token.revoked_at = start.isoformat()
    clock.time = start + 25 * DAY
    assert not ends_soon(token)


def test_anonymous_developer_token_never_ends(
    hub: Hub, clock: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GPH_INSECURE_MCP", "1")
    vault = hub.vault()
    anonymous = vault.verify_token("")
    with pytest.raises(ValidationError, match="never ends"):
        vault.set_token_end(anonymous.id, 30)
    assert vault.set_token_end(anonymous.id, None).expires_at is None
    clock.time += 3650 * DAY
    assert token_state(vault.verify_token("")) == "active"


# ---- activity: once an hour, and never a reason to let the token in ------------------


def test_looping_agent_leaves_one_record_an_hour(world: World) -> None:
    world.clock.time = world.end
    for _ in range(20):
        assert world.tool("search").status_code == 401
    assert len(world.records("token_expired")) == 1
    world.clock.time = world.end + timedelta(hours=1) - SECOND
    world.tool("search")
    assert len(world.records("token_expired")) == 1
    world.clock.time = world.end + timedelta(hours=1)
    world.tool("search")
    world.tool("search")
    assert len(world.records("token_expired")) == 2
    # Each token has its own hour.
    other, raw = world.vault.create_token("synthetic other", expires_in_days=30)
    world.clock.time += 30 * DAY
    world.post("tools/list", {}, raw=raw)
    assert world.records("token_expired")[0].token_id == other.id


def test_hour_survives_a_restart_and_a_clock_that_jumps_back(hub: Hub, clock: Clock) -> None:
    vault = hub.vault()
    token, raw = vault.create_token("synthetic", expires_in_days=30)

    def refused(times: int = 3) -> int:
        opened = hub.vault()
        for _ in range(times):
            with pytest.raises(TokenEndedError):
                opened.verify_token(raw)
        return sum(e.action == "token_expired" for e in opened.list_activity())

    clock.time += 40 * DAY
    assert refused() == 1 and refused() == 1
    clock.time -= 2 * DAY  # still after the end; the first record is now in the future
    assert refused() == 2 and refused() == 2
    assert vault.get_token(token.id).expires_at == token.expires_at


@pytest.mark.parametrize("failure", ["busy", "disk full"])
def test_refusal_stands_if_it_cannot_be_recorded(
    world: World, monkeypatch: pytest.MonkeyPatch, hub_log: Lines, failure: str
) -> None:
    record = ActivityLog.record

    def broken(self: ActivityLog, action: str, outcome: str, **kwargs: Any) -> int:
        if action == "token_expired":
            raise DatabaseBusyError() if failure == "busy" else RuntimeError("synthetic text")
        return record(self, action, outcome, **kwargs)

    world.clock.time = world.end - SECOND
    link, deposit = world.link(), world.deposit("rotate_secret")
    world.clock.time = world.end
    with monkeypatch.context() as patched:
        patched.setattr(ActivityLog, "record", broken)
        assert (world.tool("search").status_code, link().status_code) == (401, 410)
        assert deposit().status_code == 410
        logged = logged_by(hub_log)
        assert "The refusal of an ended token is complete" in logged
        assert "synthetic" not in logged
    # The record is not lost for an hour: the next refusal writes it.
    assert world.tool("search").status_code == 401
    assert len(world.records("token_expired")) == 1


def test_change_of_the_end_needs_its_record(
    hub: Hub, monkeypatch: pytest.MonkeyPatch
) -> None:
    vault = hub.vault()
    token, _raw = vault.create_token("synthetic", expires_in_days=30)

    def busy(*args: Any, **kwargs: Any) -> int:
        raise DatabaseBusyError()

    monkeypatch.setattr(ActivityLog, "record", busy)
    with pytest.raises(DatabaseBusyError):
        vault.set_token_end(token.id, None)
    assert vault.get_token(token.id).expires_at == token.expires_at


# ---- vaults and backups from before -------------------------------------------------


@pytest.fixture()
def schema_7(tmp_path: Path) -> tuple[Path, dict[str, Any]]:
    folder = tmp_path / "before"
    with zipfile.ZipFile(Path(__file__).parent / "fixtures" / "schema_7.zip") as archive:
        archive.extractall(folder)
    return folder, json.loads((folder / "facts.json").read_text())


@pytest.mark.parametrize("source", ["database", "backup"])
def test_tokens_from_before_never_end(
    schema_7: tuple[Path, dict[str, Any]], tmp_path: Path, clock: Clock, source: str
) -> None:
    folder, facts = schema_7
    path = folder / "vault.db"
    if source == "backup":
        path = tmp_path / "restored" / "vault.db"
        Vault.restore_backup(
            (folder / "vault.gph-backup").read_bytes(), path, password=facts["password"]
        )
    vault = Vault(path)
    vault.unlock(facts["password"])
    assert vault._require_unlocked().schema_version == 9
    clock.time += 3650 * DAY
    for name, raw in facts["live"].items():
        token = vault.verify_token(raw)
        assert (token.name, token.expires_at, token_state(token)) == (name, None, "active")
        assert [e.name for e in vault.agent_search(raw, "synthetic")] == ["Synthetic API"]
    for raw in facts["revoked"].values():
        with pytest.raises(TokenError, match="revoked"):
            vault.verify_token(raw)
    [wide] = [t for t in vault.list_tokens() if t.name == "synthetic wide"]
    assert (wide.client_name, wide.grants["rotate_secret"]) == ("Codex", True)
    [asked] = vault.maintenance.list_retirement_requests(status="pending")
    ended = vault.set_token_end(wide.id, 30)
    clock.time += 30 * DAY
    with pytest.raises(TokenEndedError):
        vault.verify_token(facts["live"]["synthetic wide"])
    with pytest.raises(ConflictError):
        vault.maintenance.decide_retirement(asked.id, approve=True)
    # A backup of today keeps the end.
    again = tmp_path / "again" / "vault.db"
    Vault.restore_backup(vault.create_backup(), again, password=facts["password"])
    restored = Vault(again)
    restored.unlock(facts["password"])
    assert restored.get_token(wide.id).expires_at == ended.expires_at
    with pytest.raises(TokenEndedError):
        restored.verify_token(facts["live"]["synthetic wide"])


def test_settings_from_a_much_older_backup_are_restored(tmp_path: Path) -> None:
    """Schema 5 had no switch for owner-only names. It has to arrive as off."""
    vault, _key = Vault.create(tmp_path / "vault.db", PASSWORD)
    SettingsService(vault).update(link_lifetime_seconds=99)
    tables = vault._require_unlocked().dump_tables()
    del tables["approval_requests"]  # came with schema 9
    for row in tables["settings"]:
        del row["show_owner_only_metadata"]
    keys = {"envelopes": Keyring.load(vault.db_path).envelopes_dict()}
    assert vault._db_key is not None
    payload = json.dumps({"schema_version": 5, "tables": tables}).encode()
    document = {
        "format": "gph-backup", "version": 1, "schema_version": 5, **keys,
        "payload": base64.b64encode(crypto.encrypt(vault._db_key, payload, BACKUP_AAD)).decode(),
    }
    target = tmp_path / "restored" / "vault.db"
    Vault.restore_backup(json.dumps(document).encode(), target, password=PASSWORD)
    restored = Vault(target)
    restored.unlock(PASSWORD)
    settings = SettingsService(restored).get()
    assert (settings.link_lifetime_seconds, settings.show_owner_only_metadata) == (99, False)


def test_fixture_is_really_version_7(schema_7: tuple[Path, dict[str, Any]]) -> None:
    folder, facts = schema_7
    path = folder / "vault.db"
    key = Keyring.load(path).unwrap_password(facts["password"])
    conn = connect_encrypted(path, key)
    assert conn.execute("SELECT MAX(version) FROM schema_version").fetchone()[0] == 7
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(agent_tokens)")}
    assert "client_name" in columns and "expires_at" not in columns
    conn.close()
    assert json.loads((folder / "vault.gph-backup").read_text())["schema_version"] == 7
    assert Database(path, key).schema_version == 9


def test_record_of_a_refusal_is_found_without_reading_all_activity(hub: Hub) -> None:
    with hub.vault()._require_unlocked().use() as conn:
        plan = conn.execute(
            "EXPLAIN QUERY PLAN SELECT 1 FROM activity WHERE action = 'token_expired' "
            "AND token_id = ? AND occurred_at > ? AND occurred_at <= ?", ("a", "b", "c")
        ).fetchall()
    assert "idx_activity_token_expired" in str([tuple(row) for row in plan])


# ---- owner API ------------------------------------------------------------------------


def test_owner_api(hub: Hub, clock: Clock) -> None:
    app = hub.start()
    client = quiet_browser(app)
    owner = sign_in(client)
    plain = client.post("/api/v1/tokens", headers=owner, json={"name": "plain"}).json()["token"]
    assert (plain["expires_at"], plain["state"]) == (None, "active")
    made = client.post(
        "/api/v1/tokens", headers=owner, json={"name": "ending", "expires_in_days": 90}
    )
    token = made.json()["token"]
    assert token["expires_at"] == (clock.time + 90 * DAY).isoformat()
    path = f"/api/v1/tokens/{token['id']}"
    clock.time += 90 * DAY
    assert client.get(path).json()["token"]["state"] == "expired"
    listed = {t["name"]: t["state"] for t in client.get("/api/v1/tokens").json()["tokens"]}
    assert (listed["ending"], listed["plain"]) == ("expired", "active")
    # Permissions of an ended token can be changed; they count once it is extended.
    grants = client.patch(f"{path}/grants", headers=owner, json={"grants": {"create_entry": True}})
    assert grants.status_code == 200 and grants.json()["token"]["state"] == "expired"

    for body in ({}, {"expires_in_days": 31}, {"expires_in_days": "30"},
                 {"expires_in_days": True}, {"expires_at": None}):
        for answer in (
            client.patch(f"{path}/expiry", headers=owner, json=body),
            client.post("/api/v1/tokens", headers=owner, json={"name": "x", **body})
            if body else None,
        ):
            if answer is not None:
                assert (answer.status_code, code_of(answer)) == (400, "VALIDATION_ERROR"), body
    changed = client.patch(f"{path}/expiry", headers=owner, json={"expires_in_days": 30})
    assert changed.json()["token"]["expires_at"] == (clock.time + 30 * DAY).isoformat()
    assert changed.json()["token"]["state"] == "active"
    never = client.patch(f"{path}/expiry", headers=owner, json={"expires_in_days": None})
    assert never.json()["token"]["expires_at"] is None
    assert client.patch(f"{path}/expiry", json={"expires_in_days": 30}).status_code == 403
    missing = client.patch(
        "/api/v1/tokens/none/expiry", headers=owner, json={"expires_in_days": 30}
    )
    assert missing.status_code == 404
    client.post(f"{path}/revoke", headers=owner)
    late = client.patch(f"{path}/expiry", headers=owner, json={"expires_in_days": None})
    assert (late.status_code, code_of(late)) == (403, "TOKEN_REVOKED")
    assert client.get(path).json()["token"]["state"] == "revoked"
    assert quiet_browser(app).patch(
        f"{path}/expiry", json={"expires_in_days": 30}
    ).status_code == 401


# ---- website -----------------------------------------------------------------------------


def row_of(page: str, token_id: str) -> str:
    found = re.search(rf'<tr data-token-id="{token_id}".*?</tr>', page, re.DOTALL)
    assert found
    return " ".join(re.sub(r"<[^>]+>", " ", found.group()).split()) + " " + found.group()


def test_pages(hub: Hub, clock: Clock) -> None:
    app = hub.start()
    vault: Vault = app.state.vault
    client = quiet_browser(app)
    client.headers["accept"] = "text/html"
    csrf = sign_in(client)["X-CSRF-Token"]

    def send(path: str, **data: str) -> Any:
        return client.post(path, data={"csrf_token": csrf, **data})

    page = client.get("/tokens").text
    # The page offers 30 days first. A request without an end still means never.
    assert '<option value="30" selected>' in page
    for choice, days in (("never", None), ("30", 30), ("90", 90), (None, None)):
        data = {"name": f"made {choice}", "entry_scope": "all_active"}
        made = send("/tokens", **data, **({"expires_in_days": choice} if choice else {}))
        assert made.status_code == 201
        assert ("Never ends" in made.text) and (
            bool(re.search(r"· Ends (<time[^>]*>)?2", made.text)) is (days is not None))
        token = vault.list_tokens()[-1]
        assert token.expires_at == (
            None if days is None else (clock.time + days * DAY).isoformat()
        )
    wrong = send("/tokens", name="wrong", expires_in_days="31")
    assert wrong.status_code == 400 and "Choose 30 days, 90 days or Never" in wrong.text
    kept = send("/tokens", name="wrong", expires_in_days="90", client="nobody")
    assert kept.status_code == 400 and '<option value="90" selected>' in kept.text

    ids = {t.name: t.id for t in vault.list_tokens()}
    asked = vault.create_token(
        "asks", entry_scope="all_active", grants=["request_retirement", "create_entry"],
        expires_in_days=30,
    )[0]
    entry = vault.create_entry(
        name="Limited", entry_type="other", fields=[], allowed_token_ids=[asked.id]
    )
    vault.maintenance.request_retirement(token=asked, entry_ref=entry.id)
    assert "Ends soon" not in client.get("/tokens").text
    clock.time += 25 * DAY
    page = client.get("/tokens").text
    assert "Ends soon" in row_of(page, ids["made 30"])
    assert "Ends soon" not in row_of(page, ids["made 90"])

    clock.time += 5 * DAY
    page = client.get("/tokens").text
    row = row_of(page, ids["made 30"])
    assert 'data-state="expired"' in row and "Ended" in row and "No access" in row
    assert "tool-link" in row and 'data-state="active"' in row_of(page, ids["made 90"])
    counts = dict(re.findall(r'data-status="(\w+)"[^>]*>\w+ <span>(\d+)<', page))
    assert counts == {"active": "4", "expired": "2", "revoked": "0"}
    ended = client.get(f"/tokens/{asked.id}").text
    assert "The tool has no access until you set a new end date." in ended
    # The entry form keeps an expired token that the owner chose, and names its state.
    form = client.get(f"/entries/{entry.id}/edit").text
    assert "asks (expired)" in form and f'value="{asked.id}" checked' in form
    assert f'name="original_allowed_token_ids" value="{asked.id}"' in form
    assert "tokens that are all revoked" not in form
    # It cannot create entries now, so the Add entry page does not offer it.
    assert "No connected tool can add entries yet" in client.get("/entries/new").text
    preview = client.get(f"/entries/{entry.id}").text
    assert '<span class="badge is-warn">expired</span>' in preview  # orange: it can come back
    decision = entry_access_decision(vault.get_token(asked.id), vault.get_entry(entry.id))
    assert not (decision.token_live or decision.discover or decision.hub or decision.fetch)
    # Taking the expired token off the entry is a change, so the preview shows it.
    unticked = client.post(
        "/entries/preview-access", headers={"X-CSRF-Token": csrf},
        json={"token_scope": "selected_only", "token_ids": [], "modes": ["hub"],
              "entry_id": entry.id, "expected_revision": vault.get_entry(entry.id).revision},
    )
    assert unticked.status_code == 200 and "Restricted to 1 selected" not in unticked.text
    review = client.get("/retirement-requests").text
    assert "The requesting token has ended." in review and 'data-stale="true"' in review

    path = f"/tokens/{asked.id}/expiry"
    assert send(path, expires_in_days="31").status_code == 400
    assert send(path).status_code == 400
    assert client.post(path, data={"expires_in_days": "30"}).status_code in {400, 403}
    assert token_state(vault.get_token(asked.id)) == "expired"
    saved = send(path, expires_in_days="30")
    assert saved.headers["location"] == f"/tokens/{asked.id}?notice=end_date_saved"
    assert token_state(vault.get_token(asked.id)) == "active"
    assert 'data-stale="false"' in client.get("/retirement-requests").text
    vault.revoke_token(asked.id)
    late = send(path, expires_in_days="never")
    assert late.status_code == 400 and "A revoked token cannot come back" in late.text
    page = client.get(f"/tokens/{asked.id}?change=end").text
    assert f'action="{path}"' not in page and "This tool was stopped" in page
    # The entry page still names a revoked token that the entry allows.
    assert "<dt>Allowed tokens</dt><dd>asks</dd>" in client.get(f"/entries/{entry.id}").text
    activity = client.get("/activity?category=tokens").text
    assert "token_end_changed" in activity and "30 days" in activity
    assert send("/tokens/none/expiry", expires_in_days="30").status_code == 404


def open_tokens(page: Page, base: str) -> None:
    page.goto(base + "/tokens")
    expect(page.locator(".token-list")).to_be_visible()


@pytest.mark.parametrize("width", [1280, 375, 320])
def test_page_in_a_browser(
    hub: Hub, clock: Clock, browser: Browser, width: int
) -> None:
    vault = hub.vault()
    ending, _ = vault.create_token("Synthetic ending", entry_scope="all_active",
                                   expires_in_days=30, client_name="Codex")
    clock.time += 25 * DAY
    vault.create_token("Synthetic quarter", entry_scope="all_active", expires_in_days=90)
    vault.lock()
    sock = socket.create_server(("127.0.0.1", 0))
    base = f"http://127.0.0.1:{sock.getsockname()[1]}"
    app = hub.start()
    server = _ServerThread(app, sock)
    server.start()
    context = browser.new_context(viewport={"width": width, "height": 800})
    try:
        page = context.new_page()
        page.goto(base + "/sign-in")
        page.fill("input[type=password]", PASSWORD)
        page.click("button[type=submit]")
        page.wait_for_url("**/entries")
        open_tokens(page, base)
        row = page.locator(f"tr[data-token-id='{ending.id}']")
        expect(row).to_contain_text("Ends soon", ignore_case=True)

        clock.time += 5 * DAY
        open_tokens(page, base)
        expect(row).to_be_hidden()
        wide = "document.documentElement.scrollWidth <= window.innerWidth"
        assert page.evaluate(wide)
        expired = page.get_by_role("button", name=re.compile("^Ended"))
        expired.focus()
        page.keyboard.press("Enter")
        expect(row).to_be_visible()
        expect(page.get_by_role("button", name=re.compile("^Stopped"))).to_be_visible()
        assert page.evaluate(wide)
        row.get_by_role("link", name="Open Synthetic ending").click()
        card = page.locator("#end")
        expect(card).to_contain_text("Ended")
        card.get_by_role("link", name="Change").click()
        # Nothing is chosen for the owner, so a stray click changes nothing.
        card.get_by_role("button", name="Save").click()
        expect(card.locator("form")).to_be_visible()
        assert page.evaluate(wide)
        card.get_by_label(re.compile("^90 days from now")).check()
        card.get_by_role("button", name="Save").click()
        expect(page.locator(".notice")).to_contain_text("end date saved")
        expect(page.locator("#end")).to_contain_text(re.compile("Ends in (89|90) days"))
        assert page.evaluate(wide)
        open_tokens(page, base)
        expect(row).to_be_visible()

        # A draft never leaks its end into the next token.
        page.evaluate("document.querySelector('[data-choose=create]').click()")
        page.locator("[data-client='Cursor']").click()
        end = page.get_by_label("When does it end?")
        expect(end).to_have_value("30")
        end.select_option("never")
        page.locator("#client-select").select_option("Codex")
        expect(end).to_have_value("30")
        assert page.evaluate(wide)
        # An expired token can come back, so its name stays taken.
        app.state.vault.create_token("Cursor", expires_in_days=30)
        clock.time += 30 * DAY
        open_tokens(page, base)
        page.evaluate("document.querySelector('[data-choose=create]').click()")
        page.locator("[data-client='Cursor']").click()
        expect(page.locator("#token-name")).to_have_value("Cursor 2")
    finally:
        context.close()
        server.stop()
        sock.close()


def test_link_error_is_still_uniform(world: World) -> None:
    world.clock.time = world.end - SECOND
    issued = world.services.fetch_links.issue(
        entry_id=world.entry.id, field_label="token", token_id=world.token.id,
        source_ip="127.0.0.1",
    )
    world.clock.time = world.end
    with pytest.raises(LinkGoneError) as refused:
        world.services.fetch_links.redeem(issued.token, source_ip="127.0.0.1")
    assert refused.value.message == LinkGoneError().message
    assert [e.outcome for e in world.records("link_refused")] == ["warning"]
