"""Key-file opening: once at process start, for agents only, never a sign-in."""

from __future__ import annotations

import asyncio
import html
import logging
import os
import stat
import subprocess
import threading
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import httpx2
import pytest
import sqlcipher3
from fastapi import FastAPI
from fastapi.testclient import TestClient
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from password_hub import Vault, crypto
from password_hub.activity import ActivityLog
from password_hub.app import create_app, create_app_from_env, create_full_app_from_env
from password_hub.db import Database
from password_hub.errors import AuthError, HubLockedError, ValidationError
from password_hub.hub_state import STARTUP_MESSAGES
from password_hub.keyring import write_key_file
from password_hub.owner_api import KEY_FILE_LOCK_NOTE
from password_hub.sessions import SessionService

ROOT = Path(__file__).resolve().parent.parent
PASSWORD = "synthetic owner password"
CANARY = "SYNTH_CANARY_AUTOMATIC_OPEN_4c1d9e"
KEYFILE_ROUTES = ("/sign-in/keyfile", "/api/v1/auth/unlock-keyfile")


class Hub:
    """A synthetic vault that can be 'restarted' into a new Vault and app."""

    def __init__(self, directory: Path) -> None:
        self.db_path = directory / "data" / "vault.db"
        self.key_file = directory / "keyfile" / "hub.key"
        self.db_path.parent.mkdir()
        self.key_file.parent.mkdir()
        vault, self.recovery_key = Vault.create(self.db_path, PASSWORD)
        self.entry = vault.create_entry(
            name="Synthetic API",
            entry_type="api_key_or_token",
            fields=[
                {"label": "service", "kind": "plain", "value": "Synthetic"},
                {"label": "base_url", "kind": "plain", "value": "https://api.example.test"},
                {"label": "token", "kind": "secret", "value": CANARY},
            ],
        )
        _, self.agent_token = vault.create_token("synthetic agent", entry_scope="all_active")
        vault.set_key_file_enabled(True, self.key_file)
        self.key_hex = self.key_file.read_text()
        vault.lock()

    def vault(self) -> Vault:
        """A separate password-opened vault for arranging or reading state."""
        vault = Vault(self.db_path)
        vault.unlock(PASSWORD)
        return vault

    def start(self, factory: Callable[[], FastAPI] = create_full_app_from_env) -> Any:
        return factory()


@pytest.fixture()
def hub(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Hub]:
    monkeypatch.delenv("GPH_INSECURE_MCP", raising=False)
    created = Hub(tmp_path)
    monkeypatch.setenv("GPH_DB_PATH", str(created.db_path))
    monkeypatch.setenv("GPH_KEY_FILE_PATH", str(created.key_file))
    monkeypatch.setenv("GPH_SECURE_COOKIES", "0")
    yield created


def browser(app: Any, cookies: Any = None) -> TestClient:
    client = TestClient(app, client=("127.0.0.1", 55000), follow_redirects=False)
    if cookies is not None:
        client.cookies.update(cookies)
    return client


def sign_in(client: TestClient) -> dict[str, str]:
    response = client.post("/api/v1/auth/unlock", json={"password": PASSWORD})
    assert response.status_code == 200, response.text
    return {"X-CSRF-Token": str(response.json()["csrf_token"])}


def assert_signed_out(client: TestClient) -> None:
    assert client.get("/api/v1/entries").status_code in (401, 423)
    page = client.get("/entries")
    assert (page.status_code, page.headers.get("location")) == (303, "/sign-in")


# ---- no key-file request and no old cookie gives an owner session -------------


@pytest.mark.parametrize("vault_open", [False, True])
@pytest.mark.parametrize("route", KEYFILE_ROUTES)
def test_no_key_file_request_gives_an_owner_session(
    hub: Hub, route: str, vault_open: bool
) -> None:
    app = hub.start()
    if vault_open and app.state.vault.locked:
        app.state.vault.unlock(PASSWORD)
    if not vault_open:
        app.state.vault.lock()
    client = browser(app)
    response = client.post(route)
    assert "set-cookie" not in response.headers, "a key-file request set a session cookie"
    assert response.status_code == 404
    assert_signed_out(client)
    assert app.state.vault.locked is not vault_open
    if not vault_open:
        app.state.vault.unlock(PASSWORD)
    rows = app.state.vault._require_unlocked().query("SELECT * FROM owner_sessions")
    assert rows == []


@pytest.mark.parametrize("opened_by", ["key file", "password"])
def test_cookie_from_before_a_restart_stays_dead(hub: Hub, opened_by: str) -> None:
    first = hub.start()
    first.state.vault.lock()
    # Bring both processes to the same in-memory session epoch, as a first
    # password sign-in in each process does.
    first.state.vault.session_epoch = 0
    old = browser(first)
    csrf = sign_in(old)
    assert old.get("/api/v1/entries").status_code == 200

    # The process ends without Lock or Sign out; a new one uses the same file.
    second = Vault(hub.db_path)
    app = create_app(vault=second)
    app.state.config.secure_cookies = False
    if opened_by == "key file":
        second.unlock_with_key_file(hub.key_file)
    else:
        sign_in(browser(app))
    assert not second.locked

    revived = browser(app, old.cookies)
    write = revived.patch("/api/v1/settings", headers=csrf, json={"link_lifetime_seconds": 99})
    assert write.status_code == 401, "an old cookie can write without the password"
    assert revived.get("/api/v1/entries").status_code == 401
    assert_signed_out(revived)
    sessions = second._require_unlocked().query("SELECT * FROM owner_sessions")
    assert len(sessions) == (0 if opened_by == "key file" else 1)


def test_agent_works_after_a_restart_and_the_website_still_asks(hub: Hub) -> None:
    before = hub.start()
    if before.state.vault.locked:
        before.state.vault.unlock(PASSWORD)
    owner = browser(before)
    sign_in(owner)

    app = hub.start()
    assert not app.state.vault.locked, "the enabled key file did not open the vault"
    found = app.state.vault.agent_search(hub.agent_token, "synthetic", source_address="t")
    assert [item.name for item in found] == ["Synthetic API"]

    async def agent_search() -> str:
        transport = httpx2.ASGITransport(app=app, client=("10.0.0.5", 5000))
        async with (
            app.router.lifespan_context(app),
            httpx2.AsyncClient(
                transport=transport,
                base_url="http://hub",
                headers={"Authorization": f"Bearer {hub.agent_token}"},
            ) as http_client,
            Client(streamable_http_client("http://hub/mcp", http_client=http_client)) as mcp,
        ):
            return str(await mcp.call_tool("search", {"query": "synthetic"}))

    found_over_mcp = asyncio.run(agent_search())
    assert "Synthetic API" in found_over_mcp and CANARY not in found_over_mcp
    assert_signed_out(browser(app))
    assert_signed_out(browser(app, owner.cookies))


def test_manual_lock_holds_until_the_next_restart(hub: Hub) -> None:
    app = hub.start()
    client = browser(app)
    csrf = sign_in(client)
    assert client.post("/api/v1/auth/lock", headers=csrf).status_code == 200
    for path in ("/", "/sign-in", "/healthz", "/settings", "/api/v1/auth/status"):
        client.get(path)
    for route in KEYFILE_ROUTES:
        assert client.post(route).status_code == 404
    denied = client.post("/api/v1/auth/unlock", json={"password": "wrong"})
    assert denied.status_code == 401
    assert client.get("/healthz").json()["locked"] is True
    with pytest.raises(HubLockedError):
        app.state.vault.agent_search(hub.agent_token, "synthetic", source_address="t")
    assert not hub.start().state.vault.locked


def test_only_an_open_from_the_locked_state_signs_browsers_out(hub: Hub) -> None:
    app = hub.start()
    first, second = browser(app), browser(app)
    sign_in(first)
    sign_in(second)
    wrong = second.post("/api/v1/auth/unlock", json={"password": "wrong"})
    assert wrong.status_code == 401
    assert first.get("/api/v1/entries").status_code == 200
    assert second.get("/api/v1/entries").status_code == 200

    # A wrong password against a locked vault must not touch stored sessions.
    other = Vault(hub.db_path)
    with pytest.raises(AuthError):
        other.unlock("wrong")
    assert other.locked
    assert first.get("/api/v1/entries").status_code == 200


@pytest.mark.parametrize("opened_by", ["key file", "password"])
def test_vault_stays_locked_when_old_sessions_cannot_be_removed(
    hub: Hub, opened_by: str
) -> None:
    arrange = hub.vault()
    unlocks = len([e for e in arrange.list_activity() if e.action == "unlock"])
    arrange._require_unlocked().execute(
        "CREATE TRIGGER synthetic_block BEFORE DELETE ON owner_sessions "
        "BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END"
    )
    SessionService(arrange).create()
    if opened_by == "key file":
        app = hub.start()
        assert app.state.vault.locked
        assert app.state.hub.startup_status == "error"
        assert browser(app).get("/healthz").json() == {"status": "ok", "locked": True}
    else:
        vault = Vault(hub.db_path)
        with pytest.raises(Exception, match="synthetic failure"):
            vault.unlock(PASSWORD)
        assert vault.locked and vault._db is None
    assert len([e for e in arrange.list_activity() if e.action == "unlock"]) == unlocks


@pytest.mark.parametrize("route", ["/sign-in", "/api/v1/auth/unlock"])
def test_wrong_password_gets_no_session_when_the_vault_opens_meanwhile(
    hub: Hub, monkeypatch: pytest.MonkeyPatch, route: str
) -> None:
    app = hub.start()
    vault = app.state.vault
    vault.lock()
    unlock = vault.unlock
    seen: list[bool] = []

    def opened_by_somebody_else_first(password: str) -> None:
        seen.append(vault.locked)
        unlock(PASSWORD)
        unlock(password)

    monkeypatch.setattr(vault, "unlock", opened_by_somebody_else_first)
    client = browser(app)
    body = {"password": "wrong"}
    if route == "/sign-in":
        response = client.post(route, data=body)
    else:
        response = client.post(route, json=body)
    assert seen == [True], "the route must have seen a locked vault"
    assert not vault.locked
    assert "set-cookie" not in response.headers, "a wrong password got a session"
    assert response.status_code == 401
    assert_signed_out(client)
    assert vault._require_unlocked().query("SELECT * FROM owner_sessions") == []


def test_unlock_on_an_open_vault_checks_the_password_and_changes_nothing(hub: Hub) -> None:
    app = hub.start()
    client = browser(app)
    sign_in(client)
    vault = app.state.vault
    before = (vault.session_epoch, vault._db, len(vault.list_activity()))
    with pytest.raises(AuthError):
        vault.unlock("wrong")
    vault.unlock(PASSWORD)
    assert (vault.session_epoch, vault._db, len(vault.list_activity())) == before
    assert client.get("/api/v1/entries").status_code == 200


# ---- every failure leaves the hub running and locked --------------------------


def _turned_off(hub: Hub, monkeypatch: pytest.MonkeyPatch) -> None:
    vault = hub.vault()
    vault.set_key_file_enabled(False)
    vault.export_key_file(hub.key_file)  # a stray but fully valid key file


def _missing(hub: Hub, monkeypatch: pytest.MonkeyPatch) -> None:
    hub.key_file.unlink()


def _wrong_key(hub: Hub, monkeypatch: pytest.MonkeyPatch) -> None:
    hub.key_hex = "ab" * 32
    hub.key_file.write_text(hub.key_hex)


def _malformed(hub: Hub, monkeypatch: pytest.MonkeyPatch) -> None:
    hub.key_file.write_text("not a key")


def _wrong_mode(hub: Hub, monkeypatch: pytest.MonkeyPatch) -> None:
    hub.key_file.chmod(0o640)


def _symlink(hub: Hub, monkeypatch: pytest.MonkeyPatch) -> None:
    real = hub.key_file.with_name("real.key")
    hub.key_file.rename(real)
    hub.key_file.symlink_to(real)


def _directory(hub: Hub, monkeypatch: pytest.MonkeyPatch) -> None:
    hub.key_file.unlink()
    hub.key_file.mkdir()


def _other_owner(hub: Hub, monkeypatch: pytest.MonkeyPatch) -> None:
    uid = os.geteuid()
    monkeypatch.setattr("password_hub.keyring.os.geteuid", lambda: uid + 1)


def _insecure(hub: Hub, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GPH_INSECURE_MCP", "1")


def _no_path(hub: Hub, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GPH_KEY_FILE_PATH")


def _migration_error(hub: Hub, monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(conn: Any) -> int:
        raise RuntimeError(f"synthetic failure {CANARY} {hub.key_hex}")

    monkeypatch.setattr("password_hub.db.run_migrations", broken)


def _corrupt_keyring(hub: Hub, monkeypatch: pytest.MonkeyPatch) -> None:
    Path(str(hub.db_path) + ".keyring.json").write_text("{not json")


class Lines(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.records: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)


@pytest.fixture()
def hub_log() -> Iterator[Lines]:
    handler = Lines()
    target = logging.getLogger("uvicorn.error")
    level = target.level
    target.addHandler(handler)
    target.setLevel(logging.DEBUG)
    yield handler
    target.removeHandler(handler)
    target.setLevel(level)


@pytest.mark.parametrize("factory", [create_app_from_env, create_full_app_from_env])
@pytest.mark.parametrize(
    ("arrange", "status", "level"),
    [
        (_turned_off, "off", logging.INFO),
        (_missing, "file_missing", logging.INFO),
        (_wrong_key, "wrong_key", logging.WARNING),
        (_malformed, "wrong_key", logging.WARNING),
        (_wrong_mode, "file_unsafe", logging.WARNING),
        (_symlink, "file_unsafe", logging.WARNING),
        (_directory, "file_unsafe", logging.WARNING),
        (_other_owner, "file_unsafe", logging.WARNING),
        (_insecure, "insecure_mode", logging.INFO),
        (_no_path, "not_configured", logging.INFO),
        (_migration_error, "error", logging.WARNING),
        (_corrupt_keyring, "error", logging.WARNING),
    ],
)
def test_failed_automatic_open_leaves_the_hub_running_and_locked(
    hub: Hub,
    monkeypatch: pytest.MonkeyPatch,
    hub_log: Lines,
    caplog: pytest.LogCaptureFixture,
    factory: Callable[[], FastAPI],
    arrange: Callable[[Hub, pytest.MonkeyPatch], None],
    status: str,
    level: int,
) -> None:
    caplog.set_level(logging.DEBUG)
    before = hub.vault()
    arrange(hub, monkeypatch)
    unlocks = len([e for e in before.list_activity() if e.action == "unlock"])
    app = hub.start(factory)
    assert app.state.vault.locked and app.state.vault._db is None
    assert app.state.hub.startup_status == status

    lines = [r for r in hub_log.records if r.getMessage().startswith("Hub start: ")]
    assert [r.levelno for r in lines] == [level]
    assert STARTUP_MESSAGES[status] in lines[0].getMessage()
    logged = caplog.text + "\n".join(r.getMessage() for r in hub_log.records)
    for value in (hub.key_hex, CANARY, PASSWORD, hub.agent_token):
        assert value not in logged

    client = browser(app)
    assert client.get("/healthz").json() == {"status": "ok", "locked": True}
    assert_signed_out(client)
    # The reason is for the log and signed-in owners, not for the sign-in page.
    public = client.get("/sign-in").text + client.get("/help").text
    assert "key file" not in client.get("/sign-in").text.lower()
    assert STARTUP_MESSAGES[status] not in public
    after = len([e for e in before.list_activity() if e.action == "unlock"])
    assert after == unlocks, "a failed automatic open was recorded as an unlock"
    before.lock()


def test_first_start_without_a_vault(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GPH_DB_PATH", str(tmp_path / "vault.db"))
    monkeypatch.setenv("GPH_KEY_FILE_PATH", str(tmp_path / "hub.key"))
    app = create_full_app_from_env()
    assert app.state.vault.locked and app.state.hub.startup_status == "off"
    assert browser(app).get("/").headers["location"] == "/setup"


# ---- what the owner sees -------------------------------------------------------


def _settings_form(client: TestClient, csrf: dict[str, str], **fields: str) -> None:
    saved = client.post(
        "/settings",
        data={
            "csrf_token": csrf["X-CSRF-Token"],
            "server_instructions": "Synthetic",
            "link_lifetime_seconds": "60",
            "key_file_submitted": "1",
            **fields,
        },
    )
    assert (saved.status_code, saved.headers["location"]) == (303, "/settings?notice=saved")


def test_settings_activity_and_lock_note(hub: Hub, hub_log: Lines) -> None:
    app = hub.start()
    client = browser(app)
    csrf = sign_in(client)
    page_html = client.get("/settings").text
    assert STARTUP_MESSAGES["opened"] in page_html
    assert "On. Last start: opened by itself" in page_html
    assert "anyone who gets both the key file and the vault data can open the vault" in page_html
    assert 'id="key-file-lock-note"' in page_html
    assert 'id="key-file-path-warning"' not in page_html
    for page in ("/entries", "/entries/new", "/tokens", "/help"):
        assert f'title="{KEY_FILE_LOCK_NOTE}"' in client.get(page).text, page

    info = client.get("/api/v1/settings").json()["settings"]["key_file"]
    assert info == {
        "enabled": True,
        "path": str(hub.key_file),
        "other_path": None,
        "configured_path": str(hub.key_file),
        "used_at_restart": True,
        "last_start": {"status": "opened", "message": STARTUP_MESSAGES["opened"]},
    }
    activity = client.get("/activity").text
    assert "automatic start (key file)" in activity
    logged = "\n".join(r.getMessage() for r in hub_log.records)
    assert STARTUP_MESSAGES["opened"] in logged
    for text in (page_html, activity, logged, client.get("/api/v1/activity").text):
        assert hub.key_hex not in text and CANARY not in text

    # Off: no Lock note, the key file is gone, the startup path is remembered.
    _settings_form(client, csrf)
    assert not hub.key_file.exists()
    page_html = client.get("/settings").text
    assert "key-file-lock-note" not in page_html
    assert f'title="{KEY_FILE_LOCK_NOTE}"' not in page_html
    field = f'id="key_file_path" name="key_file_path" type="text" value="{hub.key_file}"'
    assert field in page_html
    assert app.state.config.key_file_path == hub.key_file
    on_again = client.patch("/api/v1/settings", headers=csrf, json={"key_file_enabled": True})
    assert on_again.json()["settings"]["key_file"]["used_at_restart"] is True
    assert stat.S_IMODE(hub.key_file.stat().st_mode) == 0o600
    assert not hub.start().state.vault.locked


def test_saved_path_that_a_restart_does_not_read(hub: Hub, tmp_path: Path) -> None:
    client = browser(hub.start())
    csrf = sign_in(client)
    elsewhere = tmp_path / "elsewhere.key"
    _settings_form(client, csrf, key_file_enabled="1", key_file_path=str(elsewhere))
    assert elsewhere.exists()
    assert not hub.key_file.exists(), "the key file at the earlier path still opens the vault"
    page_html = client.get("/settings").text
    assert "A restart will not use the saved key file." in page_html
    assert f"At startup the hub reads only {hub.key_file}." in page_html
    restarted = hub.start()
    assert restarted.state.vault.locked
    assert restarted.state.hub.startup_status == "file_missing"

    # The same file spelled differently must not be taken for an old one.
    same = elsewhere.parent / "keyfile" / ".." / "elsewhere.key"
    _settings_form(client, csrf, key_file_enabled="1", key_file_path=str(same))
    assert elsewhere.exists()


def _save_key_file_both_ways(
    client: TestClient, csrf: dict[str, str], enabled: bool, path: Path
) -> list[Any]:
    """Save through the API and the Settings page."""
    form = {
        "csrf_token": csrf["X-CSRF-Token"],
        "server_instructions": "Synthetic",
        "link_lifetime_seconds": "60",
        "key_file_submitted": "1",
        "key_file_path": str(path),
    }
    if enabled:
        form["key_file_enabled"] = "1"
    return [
        client.patch(
            "/api/v1/settings",
            headers=csrf,
            json={"key_file_enabled": enabled, "key_file_path": str(path)},
        ),
        client.post("/settings", data=form),
    ]


def _assert_clear_error(hub: Hub, response: Any, message: str) -> None:
    assert response.status_code == 400, response.text
    assert message in html.unescape(response.text)
    for value in (hub.key_hex, "Errno", "Error:", "synthetic failure"):
        assert value not in response.text


@pytest.mark.parametrize(
    "problem", ["read-only folder", "directory", "file as folder", "no new folder", "null byte"]
)
def test_key_file_path_that_cannot_be_written(hub: Hub, tmp_path: Path, problem: str) -> None:
    folder = tmp_path / "target"
    folder.mkdir()
    path = folder / "hub.key"
    if problem == "directory":
        path.mkdir()
    elif problem == "file as folder":
        path.write_text("synthetic")
        path = path / "hub.key"
    elif problem == "null byte":
        path = folder / "hub\x00.key"
    else:
        if os.geteuid() == 0:
            pytest.skip("root can write to a read-only folder")
        path = path / "hub.key" if problem == "no new folder" else path
        folder.chmod(0o500)
    app = hub.start()
    client = TestClient(
        app,
        client=("127.0.0.1", 55000),
        follow_redirects=False,
        raise_server_exceptions=False,
    )
    csrf = sign_in(client)
    before = client.get("/api/v1/settings").json()["settings"]["key_file"]
    leftovers = sorted(folder.rglob("*"))
    # JSON escapes the null byte, so that case compares the text before it.
    message = f"The hub could not write the key file at {path}".split("\x00")[0]
    if problem == "directory":
        message = f"{path} is not a normal file."
    for response in _save_key_file_both_ways(client, csrf, True, path):
        _assert_clear_error(hub, response, message)
    assert client.get("/api/v1/settings").json()["settings"]["key_file"] == before
    assert before["enabled"] is True and before["path"] == str(hub.key_file)
    assert hub.key_file.read_text() == hub.key_hex
    assert sorted(folder.rglob("*")) == leftovers
    folder.chmod(0o700)
    assert not hub.start().state.vault.locked


@pytest.mark.parametrize("change", ["move", "turn off"])
def test_key_file_that_cannot_be_deleted_is_never_silent(
    hub: Hub, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    client = TestClient(
        hub.start(),
        client=("127.0.0.1", 55000),
        follow_redirects=False,
        raise_server_exceptions=False,
    )
    csrf = sign_in(client)
    remove = Path.unlink

    def refuse(self: Path, missing_ok: bool = False) -> None:
        if self == hub.key_file:
            raise PermissionError(f"synthetic failure {hub.key_hex}")
        remove(self, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", refuse)
    elsewhere = tmp_path / "elsewhere.key"
    message = "Automatic opening is off, but the hub could not delete the key file at "
    if change == "move":
        message = "The hub could not delete the earlier key file at "
    message += str(hub.key_file)
    target = elsewhere if change == "move" else hub.key_file
    for response in _save_key_file_both_ways(client, csrf, change == "move", target):
        _assert_clear_error(hub, response, message)
        info = client.get("/api/v1/settings").json()["settings"]["key_file"]
        assert info["path"] == str(hub.key_file)
        assert info["enabled"] is (change == "move")
    assert not elsewhere.exists(), "a refused move left a second key file behind"
    assert hub.key_file.exists()
    assert hub.start().state.vault.locked is (change == "turn off")

    # A file that was already at the new path is not removed by a refused move.
    if change == "move":
        elsewhere.write_text(hub.key_hex)
        _save_key_file_both_ways(client, csrf, True, elsewhere)
        assert elsewhere.exists()

    # Once the file can be deleted, saving again finishes the change. The start
    # above opened the same vault file, which ended this browser's session.
    if change == "move":
        csrf = sign_in(client)
    monkeypatch.setattr(Path, "unlink", remove)
    for response in _save_key_file_both_ways(client, csrf, change == "move", target):
        assert response.status_code in (200, 303), response.text
    assert not hub.key_file.exists()


# ---- container entrypoint ------------------------------------------------------


@pytest.mark.parametrize("problem", ["wrong mode", "directory", "symlink", "none", "missing"])
def test_entrypoint_warns_about_a_bad_key_file_and_continues(tmp_path: Path, problem: str) -> None:
    key_file = tmp_path / "hub.key"
    if problem == "directory":
        key_file.mkdir()
    elif problem == "symlink":
        (tmp_path / "real.key").write_text("ab" * 32)
        (tmp_path / "real.key").chmod(0o600)
        key_file.symlink_to(tmp_path / "real.key")
    elif problem != "missing":
        key_file.write_text("ab" * 32)
        key_file.chmod(0o644 if problem == "wrong mode" else 0o600)
    # Stands in for Python: answers the TLS step, then reports that the hub started.
    python = tmp_path / "python"
    python.write_text(
        '#!/bin/sh\nif [ "$1" = "-" ]; then cat >/dev/null; echo cert; echo key; exit 0; fi\n'
        'echo "STARTED $*"\n'
    )
    python.chmod(0o755)
    result = subprocess.run(
        ["bash", str(ROOT / "packaging" / "entrypoint.sh")],
        capture_output=True,
        text=True,
        check=False,
        env={
            "PATH": os.environ["PATH"],
            "GPH_PYTHON": str(python),
            "GPH_DB_PATH": str(tmp_path / "data" / "vault.db"),
            "GPH_KEY_FILE_PATH": str(key_file),
        },
    )
    assert result.returncode == 0, result.stderr
    assert "STARTED -m uvicorn" in result.stdout
    assert ("warning: key file" in result.stderr) is (problem not in {"none", "missing"})
    assert "ab" * 32 not in result.stdout + result.stderr


@pytest.mark.parametrize("victim", ["vault", "keyring", "other file", "link to other file"])
def test_key_file_never_replaces_another_file(hub: Hub, tmp_path: Path, victim: str) -> None:
    client = browser(hub.start())
    csrf = sign_in(client)
    other = tmp_path / "notes.txt"
    other.write_text("synthetic notes")
    path = other
    if victim == "vault":
        path = hub.db_path
    elif victim == "keyring":
        path = Path(str(hub.db_path) + ".keyring.json")
    elif victim == "link to other file":
        path = tmp_path / "link.key"
        path.symlink_to(other)
    inode, start = path.lstat().st_ino, path.read_bytes()[:16]
    message = f"{path} already holds something else."
    if victim == "link to other file":
        message = f"{path} is not a normal file."
    for response in _save_key_file_both_ways(client, csrf, True, path):
        _assert_clear_error(hub, response, message)
    assert (path.lstat().st_ino, path.read_bytes()[:16]) == (inode, start)
    assert hub.key_file.read_text() == hub.key_hex
    assert not hub.start().state.vault.locked


def test_key_file_replaces_an_old_key_file_or_an_empty_file(hub: Hub, tmp_path: Path) -> None:
    client = browser(hub.start())
    csrf = sign_in(client)
    for name, content in (("old.key", "cd" * 32 + "\n"), ("empty.key", "")):
        path = tmp_path / name
        path.write_text(content)
        for response in _save_key_file_both_ways(client, csrf, True, path):
            assert response.status_code in (200, 303), response.text
        assert path.read_text() == hub.key_hex


# ---- failures while the setting is saved ---------------------------------------


class FailingConnection:
    """Passes everything on, but fails chosen saves of the key-file setting.

    ``step`` says where a save fails: at its first write or at its commit.
    ``failing`` holds the numbers of the saves that fail, counted from 1.
    """

    def __init__(self, conn: Any, step: str, failing: set[int]) -> None:
        self._conn, self._step, self._failing = conn, step, failing
        self._saves, self._in_save = 0, False

    def __getattr__(self, name: str) -> Any:
        return getattr(self._conn, name)

    def _fail(self, step: str) -> None:
        if step == self._step and self._saves in self._failing:
            raise sqlcipher3.OperationalError("synthetic failure: database or disk is full")

    def execute(self, sql: str, *args: Any) -> Any:
        if " meta " in sql and not sql.startswith("SELECT") and not self._in_save:
            self._in_save = True
            self._saves += 1
            self._fail("write")
        return self._conn.execute(sql, *args)

    def commit(self) -> None:
        if self._in_save:
            self._fail("commit")
        self._in_save = False
        self._conn.commit()

    def rollback(self) -> None:
        self._in_save = False
        self._conn.rollback()


def _key_file_client(hub: Hub) -> tuple[TestClient, dict[str, str], Any]:
    app = hub.start()
    client = TestClient(
        app,
        client=("127.0.0.1", 55000),
        follow_redirects=False,
        raise_server_exceptions=False,
    )
    return client, sign_in(client), app.state.vault


def _key_file_state(client: TestClient) -> Any:
    return client.get("/api/v1/settings").json()["settings"]["key_file"]


@pytest.mark.parametrize("step", ["write", "commit"])
@pytest.mark.parametrize(
    "change", ["turn on", "move", "same path", "onto other key", "onto empty file"]
)
def test_failed_save_puts_everything_back(
    hub: Hub, tmp_path: Path, change: str, step: str
) -> None:
    client, csrf, vault = _key_file_client(hub)
    target = tmp_path / "elsewhere.key"
    if change == "turn on":
        vault.set_key_file_enabled(False)
    elif change == "same path":
        target = hub.key_file
    elif change == "onto other key":
        target.write_text("cd" * 32 + "\n")
        target.chmod(0o640)
    elif change == "onto empty file":
        target.touch()

    def files() -> list[Any]:
        return [
            (str(p), p.is_symlink(), p.read_bytes(), stat.S_IMODE(p.stat().st_mode))
            for p in sorted([*tmp_path.glob("*.key"), *hub.key_file.parent.iterdir()])
        ]

    before, files_before = _key_file_state(client), files()
    vault._db.conn = FailingConnection(vault._db.conn, step, {1, 2})
    for response in _save_key_file_both_ways(client, csrf, True, target):
        _assert_clear_error(
            hub,
            response,
            "The hub could not save the change in the vault. The startup setting was not changed.",
        )
        assert _key_file_state(client) == before
        assert files() == files_before
    assert hub.start().state.vault.locked is (change == "turn on")


def test_key_file_is_named_if_its_write_fails_but_the_file_is_there(
    hub: Hub, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, _csrf, vault = _key_file_client(hub)
    elsewhere = tmp_path / "elsewhere.key"

    def late_error(path: Path, db_key: bytes) -> None:
        write_key_file(path, db_key)
        raise OSError("synthetic failure")

    with monkeypatch.context() as patched:
        patched.setattr("password_hub.vault.write_key_file", late_error)
        with pytest.raises(ValidationError):
            vault.set_key_file_enabled(True, elsewhere)
    info = _key_file_state(client)
    assert (info["enabled"], info["path"]) == (True, str(hub.key_file))
    # The vault still names the new file, so turning it off deletes both.
    assert elsewhere.exists()
    vault.set_key_file_enabled(False)
    assert not elsewhere.exists() and not hub.key_file.exists()


def test_refused_delete_when_the_setting_cannot_be_put_back(
    hub: Hub, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, csrf, vault = _key_file_client(hub)
    remove = Path.unlink

    def refuse(self: Path, missing_ok: bool = False) -> None:
        if self == hub.key_file:
            raise PermissionError("synthetic failure")
        remove(self, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", refuse)
    # The saves are: name the new path, turn it on, put the earlier setting back.
    vault._db.conn = FailingConnection(vault._db.conn, "commit", {3})
    elsewhere = tmp_path / "elsewhere.key"
    response = client.patch(
        "/api/v1/settings",
        headers=csrf,
        json={"key_file_enabled": True, "key_file_path": str(elsewhere)},
    )
    # The new setting stays, so its file must stay, and the owner hears of both.
    _assert_clear_error(
        hub,
        response,
        f"The key file is now at {elsewhere}, but the hub could not delete the earlier key "
        f"file at {hub.key_file}. That file can still open the vault. Delete it yourself.",
    )
    info = _key_file_state(client)
    assert (info["enabled"], info["path"]) == (True, str(elsewhere))
    assert elsewhere.read_text() == hub.key_file.read_text() == hub.key_hex


def test_new_key_file_that_cannot_be_removed_again_is_named(
    hub: Hub, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, csrf, vault = _key_file_client(hub)
    elsewhere = tmp_path / "elsewhere.key"
    remove = Path.unlink

    def refuse(self: Path, missing_ok: bool = False) -> None:
        if self == elsewhere:
            raise PermissionError("synthetic failure")
        remove(self, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", refuse)
    # The saves are: name the new path, turn it on.
    vault._db.conn = FailingConnection(vault._db.conn, "commit", {2})
    response = client.patch(
        "/api/v1/settings",
        headers=csrf,
        json={"key_file_enabled": True, "key_file_path": str(elsewhere)},
    )
    _assert_clear_error(
        hub,
        response,
        f"The hub also could not remove the new key file at {elsewhere}. That file can open "
        "the vault. Delete it yourself.",
    )
    info = _key_file_state(client)
    assert (info["path"], info["other_path"]) == (str(hub.key_file), str(elsewhere))
    assert hub.key_file.exists()


@pytest.mark.parametrize("change", ["move", "turn off"])
@pytest.mark.parametrize("found", ["other file", "directory", "link to other file"])
def test_something_else_at_the_saved_path_is_never_deleted(
    hub: Hub, tmp_path: Path, change: str, found: str
) -> None:
    client, csrf, _vault = _key_file_client(hub)
    hub.key_file.unlink()
    if found == "directory":
        hub.key_file.mkdir()
    elif found == "other file":
        hub.key_file.write_text("synthetic notes")
    else:
        (tmp_path / "notes.txt").write_text("synthetic notes")
        hub.key_file.symlink_to(tmp_path / "notes.txt")
    kept = hub.key_file.lstat().st_ino
    elsewhere = tmp_path / "elsewhere.key"
    target = elsewhere if change == "move" else hub.key_file
    for response in _save_key_file_both_ways(client, csrf, change == "move", target):
        assert response.status_code in (200, 303), response.text
    assert hub.key_file.lstat().st_ino == kept
    info = _key_file_state(client)
    assert info["enabled"] is (change == "move")
    assert info["path"] == (str(elsewhere) if change == "move" else None)


def test_file_at_the_path_that_the_hub_cannot_read(hub: Hub, tmp_path: Path) -> None:
    if os.geteuid() == 0:
        pytest.skip("root can read every file")
    client, csrf, _vault = _key_file_client(hub)
    before = _key_file_state(client)
    path = tmp_path / "unreadable.key"
    path.write_text("cd" * 32)
    path.chmod(0)
    for response in _save_key_file_both_ways(client, csrf, True, path):
        _assert_clear_error(
            hub,
            response,
            f"The hub cannot read the file that is already at {path}. Delete it or choose "
            "another path. The startup setting was not changed.",
        )
    assert _key_file_state(client) == before
    assert stat.S_IMODE(path.stat().st_mode) == 0
    path.chmod(0o600)
    assert path.read_text() == "cd" * 32
    assert hub.key_file.read_text() == hub.key_hex


# ---- two opens at once ---------------------------------------------------------


def _is_closed(db: Any) -> bool:
    try:
        db.conn.execute("SELECT 1")
    except sqlcipher3.ProgrammingError:
        return True
    return False


def test_two_first_sign_ins_at_once_both_stay_signed_in(
    hub: Hub, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = hub.start()
    vault = app.state.vault
    vault.lock()
    epoch = vault.session_epoch
    first, second = browser(app), browser(app)
    opened: list[Any] = []

    def open_database(*args: Any) -> Any:
        db = Database(*args)
        opened.append(db)
        if len(opened) == 1:
            # The other browser signs in completely before this open finishes.
            sign_in(first)
        return db

    monkeypatch.setattr("password_hub.vault.Database", open_database)
    sign_in(second)
    assert len(opened) == 2
    assert first.get("/api/v1/entries").status_code == 200, "the first browser was signed out"
    assert second.get("/api/v1/entries").status_code == 200
    assert vault.session_epoch == epoch + 1
    by_password = [e for e in vault.list_activity() if e.source_address == "password"]
    assert len(by_password) == 1
    vault.lock()
    assert [_is_closed(db) for db in opened] == [True, True], "a connection outlived Lock"


def test_open_and_lock_exclude_each_other_but_hashing_does_not(
    hub: Hub, monkeypatch: pytest.MonkeyPatch
) -> None:
    vault = hub.start().state.vault
    free: dict[str, bool] = {}

    def note(step: str) -> None:
        def probe() -> None:
            free[step] = vault._state_lock.acquire(blocking=False)
            if free[step]:
                vault._state_lock.release()

        thread = threading.Thread(target=probe)
        thread.start()
        thread.join()

    record, close, derive = ActivityLog.record, Database.close, crypto.derive_key

    def noted_record(self: ActivityLog, *args: Any, **kwargs: Any) -> int:
        note("open")
        return record(self, *args, **kwargs)

    def noted_close(self: Database) -> None:
        note("lock")
        close(self)

    def noted_derive(*args: Any) -> bytes:
        note("hash")
        return derive(*args)

    monkeypatch.setattr(ActivityLog, "record", noted_record)
    monkeypatch.setattr(Database, "close", noted_close)
    monkeypatch.setattr(crypto, "derive_key", noted_derive)
    vault.lock()
    vault.unlock(PASSWORD)
    assert free == {"lock": False, "hash": True, "open": False}


def test_old_password_cannot_open_after_a_recovery_meanwhile(
    hub: Hub, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = hub.start()
    vault = app.state.vault
    vault.lock()
    opened: list[Any] = []

    def open_database(*args: Any) -> Any:
        db = Database(*args)
        opened.append(db)
        if len(opened) == 1:
            vault.recover(hub.recovery_key, "synthetic new password")
        return db

    monkeypatch.setattr("password_hub.vault.Database", open_database)
    client = browser(app)
    response = client.post("/api/v1/auth/unlock", json={"password": PASSWORD})
    assert response.status_code == 401, "the replaced password opened the vault"
    assert "set-cookie" not in response.headers
    assert vault.locked
    assert all(_is_closed(db) for db in opened)
    vault.unlock("synthetic new password")


def test_replaced_vault_object_never_stays_open(
    hub: Hub, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = hub.start()
    old = app.state.vault
    old.lock()
    opened: list[Any] = []

    def open_database(*args: Any) -> Any:
        db = Database(*args)
        opened.append(db)
        app.state.hub.replace_vault(Vault(hub.db_path))  # as a restore does
        return db

    monkeypatch.setattr("password_hub.vault.Database", open_database)
    response = browser(app).post("/api/v1/auth/unlock", json={"password": PASSWORD})
    assert response.status_code == 423
    assert "set-cookie" not in response.headers
    assert old.locked and app.state.vault.locked
    assert _is_closed(opened[0])


# ---- busy is not a wrong key ---------------------------------------------------


def test_busy_database_is_not_reported_as_a_wrong_key(
    hub: Hub, monkeypatch: pytest.MonkeyPatch, hub_log: Lines
) -> None:
    other = hub.vault()._require_unlocked()
    connect = sqlcipher3.connect
    monkeypatch.setattr(
        "password_hub.db.sqlcipher3.connect",
        lambda *args, **kwargs: connect(*args, **kwargs, timeout=0),
    )
    other.conn.execute("BEGIN EXCLUSIVE")
    app = hub.start()
    assert app.state.vault.locked
    assert app.state.hub.startup_status == "error"
    lines = [r.getMessage() for r in hub_log.records if "Hub start: " in r.getMessage()]
    assert lines == [f"Hub start: {STARTUP_MESSAGES['error']} (DB_BUSY)"]
    other.conn.rollback()
    assert not hub.start().state.vault.locked


def test_same_file_through_a_second_mount_is_not_deleted(
    hub: Hub, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Two mounts of one folder have different real paths; a linked folder with the
    # path comparison switched off stands in for that.
    second_mount = tmp_path / "second"
    second_mount.symlink_to(hub.key_file.parent)
    monkeypatch.setattr("password_hub.vault.same_key_file_path", lambda first, second: False)
    vault = hub.vault()
    vault.set_key_file_enabled(True, second_mount / hub.key_file.name)
    assert hub.key_file.read_text() == hub.key_hex
    assert not hub.start().state.vault.locked
