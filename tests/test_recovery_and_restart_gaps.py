"""Recovery never loses the new key, a broken restore never opens, and small key-file gaps.

A hard stop is simulated with a BaseException at the exact step. The next "process" is a
new Vault and app on the same files.
"""

from __future__ import annotations

import asyncio
import html
import io
import json
import logging
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import asyncssh
import httpx
import httpx2
import pytest
import sqlcipher3
import test_automatic_open as automatic
from fastapi.testclient import TestClient
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from test_automatic_open import CANARY, PASSWORD, Hub, Lines, browser, sign_in

import password_hub.backup as backup_module
import password_hub.vault as vault_module
from password_hub import Vault, backup_cli, bootstrap, crypto
from password_hub.activity import ActivityLog
from password_hub.api_call import ApiCallEngine
from password_hub.db import Database
from password_hub.entries import EntryStore
from password_hub.errors import (
    DatabaseBusyError,
    HubError,
    OperationFailedError,
    RecoveryError,
)
from password_hub.maintenance import MaintenanceService
from password_hub.models import ImportProposal
from password_hub.operations import HostKeyStore
from password_hub.search import SearchIndex
from password_hub.sessions import SessionService
from password_hub.settings import SettingsService
from password_hub.ssh_ops import SshEngine

hub = automatic.hub
hub_log = automatic.hub_log

NEW_PASSWORD = "synthetic new password"
WEBSITE, API = "website", "api"
HTML = {"accept": "text/html"}


HttpClient = httpx.AsyncClient


class HardStop(BaseException):
    """The process ends here: no handler of the hub may react to it."""


def logged_by(hub_log: Lines) -> str:
    return "\n".join(record.getMessage() for record in hub_log.records)


def quiet_browser(app: Any) -> TestClient:
    """A browser that shows a server error instead of raising it."""
    return TestClient(
        app,
        client=("127.0.0.1", 55000),
        follow_redirects=False,
        raise_server_exceptions=False,
    )


def post_password(client: TestClient, where: str, password: str) -> Any:
    if where == WEBSITE:
        return client.post("/sign-in", data={"password": password})
    return client.post("/api/v1/auth/unlock", json={"password": password})


def post_recovery(client: TestClient, where: str, key: str, password: str) -> Any:
    body = {"recovery_key": key, "new_password": password}
    if where == WEBSITE:
        return client.post("/recover", data=body)
    return client.post("/api/v1/auth/recover", json=body)


def shown_recovery_key(response: Any, where: str) -> str:
    assert response.status_code == 200, response.text
    if where == API:
        return str(response.json()["recovery_key"])
    found = re.search(r'id="recovery-key-value"[^>]*>([^<]+)<', response.text)
    assert found, "the page does not show a recovery key"
    return found.group(1)


def without_waiting(monkeypatch: pytest.MonkeyPatch) -> None:
    """A busy database answers at once instead of after the normal five seconds."""
    connect = sqlcipher3.connect
    monkeypatch.setattr("password_hub.db.BUSY_SECONDS", 0)
    monkeypatch.setattr(
        "password_hub.db.sqlcipher3.connect",
        lambda *args, **kwargs: connect(*args, **{**kwargs, "timeout": 0}),
    )


# ---- 1. the new recovery key is always shown -----------------------------------


@pytest.mark.parametrize("failure", ["reopen", "activity write", "busy"])
@pytest.mark.parametrize("vault_open", [True, False])
@pytest.mark.parametrize("where", [WEBSITE, API])
def test_recovery_shows_the_new_key_when_a_later_step_fails(
    hub: Hub,
    monkeypatch: pytest.MonkeyPatch,
    hub_log: Lines,
    where: str,
    vault_open: bool,
    failure: str,
) -> None:
    without_waiting(monkeypatch)
    conn = hub.vault()._require_unlocked().conn
    app = hub.start()
    client = quiet_browser(app)
    sign_in(client)
    if not vault_open:
        app.state.vault.lock()
    if failure == "reopen":

        def cannot_open(*args: Any) -> Any:
            raise sqlcipher3.OperationalError("synthetic failure: disk I/O error")

        monkeypatch.setattr(vault_module, "Database", cannot_open)
    elif failure == "activity write":
        conn.execute(
            "CREATE TRIGGER synthetic_block BEFORE INSERT ON activity "
            "BEGIN SELECT RAISE(ABORT, 'synthetic failure: disk is full'); END"
        )
    else:
        conn.execute("BEGIN EXCLUSIVE")

    response = post_recovery(client, where, hub.recovery_key, NEW_PASSWORD)
    new_key = shown_recovery_key(response, where)
    assert new_key != hub.recovery_key
    assert app.state.vault.locked and app.state.vault._db is None
    logged = logged_by(hub_log)
    assert "missing in the activity log" in logged
    for value in (new_key, hub.recovery_key, NEW_PASSWORD, hub.key_hex, "synthetic failure"):
        assert value not in logged

    if failure == "reopen":
        monkeypatch.setattr(vault_module, "Database", Database)
    elif failure == "activity write":
        conn.execute("DROP TRIGGER synthetic_block")
    else:
        conn.rollback()
    assert post_password(client, API, PASSWORD).status_code == 401
    assert post_password(quiet_browser(app), API, NEW_PASSWORD).status_code == 200
    assert client.get("/api/v1/entries").status_code == 401, "an old session is still alive"
    with pytest.raises(RecoveryError):
        Vault(hub.db_path).recover(hub.recovery_key, "synthetic third password")
    assert Vault(hub.db_path).recover(new_key, "synthetic third password") != new_key


@pytest.mark.parametrize("where", [WEBSITE, API])
def test_recovery_that_cannot_save_the_keys_changes_nothing(
    hub: Hub, monkeypatch: pytest.MonkeyPatch, where: str
) -> None:
    app = hub.start()
    client = quiet_browser(app)
    sign_in(client)
    keyring = Path(str(hub.db_path) + ".keyring.json")
    before = keyring.read_bytes()

    def disk_full(*args: Any, **kwargs: Any) -> None:
        raise OSError(28, "synthetic failure: No space left on device")

    with monkeypatch.context() as patched:
        patched.setattr("password_hub.keyring._atomic_write", disk_full)
        response = post_recovery(client, where, hub.recovery_key, NEW_PASSWORD)
    assert response.status_code == 500
    assert "Nothing was changed" in response.text and "synthetic failure" not in response.text
    assert keyring.read_bytes() == before
    assert client.get("/api/v1/entries").status_code == 200
    assert post_password(quiet_browser(app), API, PASSWORD).status_code == 200
    assert shown_recovery_key(post_recovery(client, where, hub.recovery_key, "x"), where)


def during_the_next_hash(monkeypatch: pytest.MonkeyPatch, action: Callable[[], None]) -> None:
    """Run ``action`` after the next password check has read its keys."""
    derive = crypto.derive_key
    pending = [action]

    def hashed(*args: Any) -> bytes:
        if pending:
            pending.pop()()
        return derive(*args)

    monkeypatch.setattr(crypto, "derive_key", hashed)


def test_password_change_never_brings_back_the_old_recovery_key(
    hub: Hub, monkeypatch: pytest.MonkeyPatch
) -> None:
    vault = hub.vault()
    shown: list[str] = []

    def recover() -> None:
        shown.append(vault.recover(hub.recovery_key, NEW_PASSWORD))
        vault.unlock(NEW_PASSWORD)

    during_the_next_hash(monkeypatch, recover)
    with pytest.raises(HubError):
        vault.change_password(PASSWORD, "synthetic other password")
    assert Vault(hub.db_path).recover(shown[0], "synthetic third password")


def test_second_recovery_at_once_does_not_replace_the_shown_key(
    hub: Hub, monkeypatch: pytest.MonkeyPatch
) -> None:
    vault = Vault(hub.db_path)
    generate = crypto.generate_recovery_key
    shown: list[str] = []

    def overtaken() -> str:
        monkeypatch.setattr(crypto, "generate_recovery_key", generate)
        shown.append(vault.recover(hub.recovery_key, NEW_PASSWORD))
        return generate()

    monkeypatch.setattr(crypto, "generate_recovery_key", overtaken)
    with pytest.raises(RecoveryError):
        vault.recover(hub.recovery_key, "synthetic other password")
    vault.unlock(NEW_PASSWORD)
    assert Vault(hub.db_path).recover(shown[0], "synthetic third password")


# ---- 2. a restore that cannot be repaired --------------------------------------


UNFINISHED = (
    "An earlier restore did not finish, and the hub could not repair it. The vault stays "
    "locked. Your password is not the problem."
)
KEYS_ONLY = "The key data of an earlier vault is here, but its database is missing."


class Tty(io.StringIO):
    def isatty(self) -> bool:
        return True


class LocalBootstrapApi:
    def __init__(self, client: TestClient) -> None:
        self.client = client

    def status(self) -> dict[str, Any]:
        return dict(self.client.get("/api/v1/bootstrap/status").json())

    def submit(self, password: str, *, confirm_recovery_key_stored: bool) -> dict[str, Any]:
        raise AssertionError("the first-run command went on")


def no_question(prompt: str) -> str:
    raise AssertionError("the command asked for a password")


def leave_broken_restore(hub: Hub, damage: str, vault_file: str) -> None:
    """The files of a stopped restore, with a record that cannot be used."""
    folder = hub.db_path.parent
    keyring = Path(str(hub.db_path) + ".keyring.json")
    record = Path(str(hub.db_path) + ".restore.json")
    (folder / ".restore-backup-db.bak").write_bytes(hub.db_path.read_bytes())
    (folder / ".restore-staged.db").write_bytes(b"synthetic staged database")
    (folder / ".restore-staged.json").write_bytes(b"synthetic staged keys")
    content = json.dumps(
        {
            "version": 1,
            "mode": "replace",
            "phase": "pending",
            "snapshots": {
                hub.db_path.name: ".restore-backup-db.bak",
                keyring.name: ".restore-backup-keys.bak",  # this file is missing
                **{hub.db_path.name + end: None for end in ("-wal", "-shm", "-journal")},
            },
            "staged": [".restore-staged.db", ".restore-staged.json"],
        }
    )
    if damage == "missing snapshot":
        record.write_text(content)
    elif damage == "cut off":
        record.write_text(content[:40])
    elif damage == "folder":
        record.mkdir()
    else:
        record.symlink_to(folder / "nothing-here")
    if vault_file == "missing":
        hub.db_path.unlink()


def everything_in(folder: Path) -> dict[str, Any]:
    return {
        path.name: (path.is_symlink(), path.read_bytes() if path.is_file() else None)
        for path in folder.iterdir()
    }


def refused_on_website_and_api(
    hub: Hub, client: TestClient, backup: bytes, error_code: str, reason: str
) -> list[str]:
    """Every request that opens, creates, recovers or restores. Returns what was shown."""
    seen: list[str] = []

    def refused(response: Any, status: int = 409) -> None:
        text = html.unescape(response.text)
        assert response.status_code == status, text
        assert reason in text
        if response.request.url.path.startswith("/api/"):
            assert response.json()["error"]["code"] == error_code
        assert "set-cookie" not in response.headers
        seen.append(text)

    refused(client.get("/sign-in"), 200)
    setup = {"password": "x", "confirm_recovery_key_stored": "1"}
    for to_sign_in in (client.get("/"), client.get("/setup"), client.post("/setup", data=setup)):
        assert to_sign_in.status_code == 303, to_sign_in.text
        assert to_sign_in.headers["location"] == "/sign-in"
    for where in (WEBSITE, API):
        refused(post_password(client, where, PASSWORD))
        refused(post_recovery(client, where, hub.recovery_key, NEW_PASSWORD))
    refused(
        client.post(
            "/api/v1/bootstrap", json={"password": "x", "confirm_recovery_key_stored": True}
        )
    )
    secret = {"X-Backup-Password": PASSWORD, "X-Backup-Confirm": "1"}
    refused(client.post("/api/v1/backup/restore", content=backup, headers=secret))
    for path in ("/api/v1/bootstrap/status", "/api/v1/auth/status"):
        status = client.get(path).json()
        assert status["bootstrap_allowed"] is False and status["configured"] is True
        assert status["blocked_by"] == error_code

    err = Tty()
    code = bootstrap.main(
        [], client=LocalBootstrapApi(client), stdin=Tty(), stdout=Tty(), stderr=err,
        getpass_fn=no_question,
    )
    assert code == 1 and reason in err.getvalue()
    return seen


@pytest.mark.parametrize("vault_file", ["present", "missing"])
@pytest.mark.parametrize("damage", ["missing snapshot", "cut off", "folder", "link"])
def test_unrepaired_restore_refuses_everything_and_keeps_every_file(
    hub: Hub, hub_log: Lines, tmp_path: Path, damage: str, vault_file: str
) -> None:
    owner = hub.vault()
    backup = owner.create_backup()
    owner.lock()
    backup_path = tmp_path / "synthetic.gphbackup"
    backup_path.write_bytes(backup)
    leave_broken_restore(hub, damage, vault_file)
    before = everything_in(hub.db_path.parent)

    # The process starts, stays locked although the key file is on, and says why.
    app = hub.start()
    client = quiet_browser(app)
    assert app.state.vault.locked
    assert app.state.hub.startup_status == "restore_unfinished"
    lines = [r for r in hub_log.records if r.getMessage().startswith("Hub start: ")]
    assert [r.levelno for r in lines] == [logging.WARNING]
    assert UNFINISHED in lines[0].getMessage()
    assert client.get("/healthz").json() == {"status": "ok", "locked": True}

    seen = [lines[0].getMessage()]

    seen += refused_on_website_and_api(hub, client, backup, "RESTORE_UNFINISHED", UNFINISHED)

    # The commands in the container.
    for extra in ([], ["--replace"]):
        out, err = Tty(), Tty()
        arguments = ["restore", str(backup_path), str(hub.db_path), *extra]
        code = backup_cli.main(
            arguments, stdin=Tty("REPLACE\n"), stdout=out, stderr=err, getpass_fn=no_question
        )
        assert code == 1 and UNFINISHED in err.getvalue() and out.getvalue() == ""
        seen.append(err.getvalue())
    # The library below all of them.
    vault = Vault(hub.db_path)
    attempts: list[Callable[[], Any]] = [
        lambda: Vault.create(hub.db_path, PASSWORD),
        lambda: vault.unlock(PASSWORD),
        lambda: vault.unlock_with_key_file(hub.key_file),
        lambda: vault.recover(hub.recovery_key, NEW_PASSWORD),
        lambda: Vault.restore_backup(backup, hub.db_path, password=PASSWORD),
    ]
    for attempt in attempts:
        with pytest.raises(HubError) as refusal:
            attempt()
        assert refusal.value.code == "RESTORE_UNFINISHED"
        assert vault.locked

    assert everything_in(hub.db_path.parent) == before
    for text in seen:
        for private in (".restore", ".bak", str(hub.db_path), PASSWORD, hub.key_hex, CANARY):
            assert private not in text

    # After the owner put the files right, the same process works again.
    if vault_file == "present" and damage in {"missing snapshot", "cut off", "link"}:
        Path(str(hub.db_path) + ".restore.json").unlink()
        assert UNFINISHED not in client.get("/sign-in").text
        assert post_password(client, WEBSITE, PASSWORD).status_code == 303


def keyring_of(hub: Hub) -> Path:
    return Path(str(hub.db_path) + ".keyring.json")


def test_key_data_without_its_database_is_never_replaced(
    hub: Hub, hub_log: Lines, tmp_path: Path
) -> None:
    owner = hub.vault()
    backup = owner.create_backup()
    owner.lock()
    away = tmp_path / "away.db"
    hub.db_path.rename(away)
    before = everything_in(hub.db_path.parent)
    app = hub.start()
    client = quiet_browser(app)
    assert app.state.vault.locked and app.state.hub.startup_status == "database_missing"
    lines = [r for r in hub_log.records if r.getMessage().startswith("Hub start: ")]
    assert [r.levelno for r in lines] == [logging.WARNING]
    assert KEYS_ONLY in lines[0].getMessage()

    seen = [lines[0].getMessage()]
    seen += refused_on_website_and_api(hub, client, backup, "DATABASE_MISSING", KEYS_ONLY)
    vault = Vault(hub.db_path)
    attempts: list[Callable[[], Any]] = [
        lambda: Vault.create(hub.db_path, PASSWORD),
        lambda: vault.unlock(PASSWORD),
        lambda: vault.recover(hub.recovery_key, NEW_PASSWORD),
    ]
    for attempt in attempts:
        with pytest.raises(HubError) as refusal:
            attempt()
        assert refusal.value.code == "DATABASE_MISSING"
    assert everything_in(hub.db_path.parent) == before
    for text in seen:
        for private in ("keyring.json", "vault.db", str(tmp_path), PASSWORD, hub.key_hex):
            assert private not in text

    # The first way out of the message: the database file comes back.
    away.rename(hub.db_path)
    assert post_password(client, WEBSITE, PASSWORD).status_code == 303


def test_moved_key_data_makes_room_for_a_new_vault(hub: Hub, tmp_path: Path) -> None:
    hub.db_path.unlink()
    client = quiet_browser(hub.start())
    assert client.get("/").headers["location"] == "/sign-in", "setup is offered over the keys"
    keyring_of(hub).rename(tmp_path / "kept.json")
    assert client.get("/").headers["location"] == "/setup"
    setup = {"password": "x", "confirm_recovery_key_stored": "1"}
    assert client.post("/setup", data=setup).status_code == 201


@pytest.mark.parametrize("way", ["restore command", "signed-in owner"])
def test_restore_works_when_only_the_key_data_is_left(
    hub: Hub, tmp_path: Path, way: str
) -> None:
    backup = hub.vault().create_backup()
    app = hub.start()
    client = quiet_browser(app)
    csrf = sign_in(client)
    hub.db_path.unlink()
    if way == "signed-in owner":  # the file vanished under an open vault
        restored = client.post(
            "/api/v1/backup/restore",
            content=backup,
            headers={**csrf, "X-Backup-Password": PASSWORD, "X-Backup-Confirm": "1"},
        )
        assert restored.status_code == 200, restored.text
    else:
        path = tmp_path / "synthetic.gphbackup"
        path.write_bytes(backup)
        app.state.vault.lock()
        arguments = ["restore", str(path), str(hub.db_path)]
        err = Tty()
        code = backup_cli.main(
            arguments, stdin=Tty(), stdout=Tty(), stderr=err, getpass_fn=no_question
        )
        assert code == 1 and "re-run with --replace" in err.getvalue()
        code = backup_cli.main(
            [*arguments, "--replace"], stdin=Tty("REPLACE\n"), stdout=Tty(), stderr=err,
            getpass_fn=lambda prompt: PASSWORD,
        )
        assert code == 0, err.getvalue()
    assert post_password(client, API, PASSWORD).status_code == 200
    assert app.state.vault.get_entry(hub.entry.id).name == "Synthetic API"


@pytest.mark.parametrize("failure", ["database", "activity"])
def test_failed_setup_leaves_nothing_that_blocks_the_next_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    def disk_full(*args: Any, **kwargs: Any) -> Any:
        raise sqlcipher3.OperationalError("synthetic failure: database or disk is full")

    with monkeypatch.context() as patched:
        if failure == "database":
            patched.setattr(vault_module, "Database", disk_full)
        else:
            patched.setattr(ActivityLog, "record", disk_full)
        with pytest.raises(sqlcipher3.OperationalError):
            Vault.create(tmp_path / "vault.db", PASSWORD)
    assert list(tmp_path.iterdir()) == []
    vault, _key = Vault.create(tmp_path / "vault.db", PASSWORD)
    assert not vault.locked


# ---- 3. a hard stop while automatic opening changes ----------------------------


class StopAt:
    """Ends the process before or after the n-th write of a setting or key file."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, step: int) -> None:
        self.step, self.seen = step, 0
        for owner, name in (
            (Vault, "_save_key_file_setting"),
            (vault_module, "write_key_file"),
            (vault_module, "_delete_key_file"),
        ):
            monkeypatch.setattr(owner, name, self._wrapped(getattr(owner, name), owner is Vault))

    def _count(self) -> None:
        self.seen += 1
        if self.seen == self.step:
            raise HardStop

    def _wrapped(self, real: Callable[..., Any], static: bool) -> Any:
        def call(*args: Any) -> Any:
            self._count()
            result = real(*args)
            self._count()
            return result

        return staticmethod(call) if static else call


def key_file_state(client: TestClient) -> dict[str, Any]:
    return dict(client.get("/api/v1/settings").json()["settings"]["key_file"])


@pytest.mark.parametrize("finish", ["save again", "turn off"])
@pytest.mark.parametrize("change", ["turn on", "move"])
def test_hard_stop_never_leaves_a_key_file_that_settings_does_not_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str, finish: str
) -> None:
    stops = 0
    for step in range(1, 40):
        folder = tmp_path / str(step)
        folder.mkdir()
        hub = Hub(folder)
        monkeypatch.setenv("GPH_DB_PATH", str(hub.db_path))
        monkeypatch.setenv("GPH_KEY_FILE_PATH", str(hub.key_file))
        monkeypatch.setenv("GPH_SECURE_COOKIES", "0")
        target = hub.key_file if change == "turn on" else folder / "elsewhere.key"
        vault = hub.vault()
        if change == "turn on":
            vault.set_key_file_enabled(False)
        with monkeypatch.context() as patched:
            StopAt(patched, step)
            try:
                vault.set_key_file_enabled(True, target)
                break
            except HardStop:
                stops += 1
        vault._require_unlocked().conn.close()  # the process is gone

        client = browser(hub.start())
        csrf = sign_in(client)
        info = key_file_state(client)
        holding = {
            str(path)
            for path in (hub.key_file, target)
            if path.exists() and path.read_text() == hub.key_hex
        }
        named = {info["path"], info.get("other_path")}
        assert holding <= named, f"a stop at step {step} left a key file without a name"
        page = client.get("/settings").text
        assert all(path in page for path in holding)
        unexpected = holding - ({info["path"]} if info["enabled"] else set())
        assert not unexpected or 'id="key-file-left-warning"' in page

        on = finish == "save again"
        body = {"key_file_enabled": on, "key_file_path": str(target)}
        saved = client.patch("/api/v1/settings", headers=csrf, json=body)
        assert saved.status_code == 200, saved.text
        info = key_file_state(client)
        assert (info["enabled"], info["path"]) == (on, str(target) if on else None)
        assert info.get("other_path") is None
        assert target.exists() is on
        assert target == hub.key_file or not hub.key_file.exists()
        assert "key-file-left-warning" not in client.get("/settings").text
    assert stops >= 6, "the change was not stopped at every step"


def test_a_move_after_a_stopped_move_leaves_one_key_file(
    hub: Hub, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    second, third = tmp_path / "second.key", tmp_path / "third.key"
    vault = hub.vault()

    def stop(*args: Any) -> None:
        raise HardStop

    with monkeypatch.context() as patched, pytest.raises(HardStop):
        patched.setattr(vault_module, "_delete_key_file", stop)
        vault.set_key_file_enabled(True, second)
    assert hub.key_file.exists() and second.exists()
    vault = hub.vault()
    vault.set_key_file_enabled(True, third)
    assert [p.exists() for p in (hub.key_file, second, third)] == [False, False, True]
    assert vault.key_file_setting() == {"key_file_enabled": "1", "key_file_path": str(third)}


@pytest.mark.parametrize("enabled", [True, False])
def test_unfinished_write_of_a_key_file_is_removed_by_the_next_save(
    hub: Hub, enabled: bool
) -> None:
    unfinished = hub.key_file.parent / ".tmp-synthetic"
    unfinished.write_text(hub.key_hex)
    other = hub.key_file.parent / ".tmp-other"
    other.write_text("cd" * 32)
    hub.vault().set_key_file_enabled(enabled, hub.key_file)
    assert not unfinished.exists(), "a copy of the key stayed beside the key file"
    assert other.exists()


@pytest.mark.parametrize("change", ["turn on", "move"])
def test_failure_after_the_path_was_named_puts_everything_back(
    hub: Hub, tmp_path: Path, change: str
) -> None:
    client, csrf, vault = automatic._key_file_client(hub)
    if change == "turn on":
        vault.set_key_file_enabled(False)
    target = tmp_path / "elsewhere.key"
    before = key_file_state(client)
    # Each request names the path, fails to turn it on, and puts the setting back.
    vault._db.conn = automatic.FailingConnection(vault._db.conn, "commit", {2, 5})
    for response in automatic._save_key_file_both_ways(client, csrf, True, target):
        automatic._assert_clear_error(
            hub,
            response,
            "The hub could not save the change in the vault. The startup setting was not changed.",
        )
        assert key_file_state(client) == before
        assert not target.exists()


# ---- 4. only a free path or a normal file --------------------------------------


@pytest.mark.parametrize("found", ["link", "dangling link", "folder", "pipe", "socket"])
def test_key_file_path_must_be_free_or_a_normal_file(
    hub: Hub, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, found: str
) -> None:
    path = tmp_path / "found.key"
    server = socket.socket(socket.AF_UNIX)
    if found == "link":
        (tmp_path / "copy.key").write_text(hub.key_hex)
        path.symlink_to(tmp_path / "copy.key")
    elif found == "dangling link":
        path.symlink_to(tmp_path / "nothing-here")
    elif found == "folder":
        path.mkdir()
    elif found == "pipe":
        os.mkfifo(path)
    else:
        monkeypatch.chdir(tmp_path)  # a socket path has a short length limit
        server.bind(path.name)
    client, csrf, _vault = automatic._key_file_client(hub)
    before = key_file_state(client)
    there = path.lstat()
    for response in automatic._save_key_file_both_ways(client, csrf, True, path):
        automatic._assert_clear_error(
            hub,
            response,
            f"{path} is not a normal file. The hub does not write a key file over a link, "
            "folder, pipe, socket or device. Choose another path. The startup setting was not "
            "changed.",
        )
    server.close()
    assert (path.lstat().st_ino, path.lstat().st_mode) == (there.st_ino, there.st_mode)
    assert key_file_state(client) == before
    assert not hub.start().state.vault.locked


# ---- 5. a recovery in the same moment as a sign-in -----------------------------


def recover_and_open(vault: Vault, recovery_key: str) -> None:
    vault.recover(recovery_key, NEW_PASSWORD)
    if vault.locked:
        vault.unlock(NEW_PASSWORD)


def assert_no_session(app: Any, response: Any) -> None:
    assert "set-cookie" not in response.headers, "the replaced password got a session"
    assert response.status_code == 401, response.text
    assert app.state.vault._require_unlocked().query("SELECT * FROM owner_sessions") == []


@pytest.mark.parametrize("where", [WEBSITE, API])
def test_old_password_on_an_open_vault_fails_after_a_recovery_meanwhile(
    hub: Hub, monkeypatch: pytest.MonkeyPatch, where: str
) -> None:
    app = hub.start()
    vault = app.state.vault
    assert not vault.locked
    during_the_next_hash(monkeypatch, lambda: recover_and_open(vault, hub.recovery_key))
    assert_no_session(app, post_password(quiet_browser(app), where, PASSWORD))


@pytest.mark.parametrize("where", [WEBSITE, API])
def test_old_password_fails_when_the_recovered_vault_was_opened_first(
    hub: Hub, monkeypatch: pytest.MonkeyPatch, where: str
) -> None:
    app = hub.start()
    vault = app.state.vault
    vault.lock()
    opened: list[Database] = []

    def open_database(*args: Any) -> Database:
        db = Database(*args)
        opened.append(db)
        if len(opened) == 1:
            recover_and_open(vault, hub.recovery_key)
        return db

    monkeypatch.setattr(vault_module, "Database", open_database)
    assert_no_session(app, post_password(quiet_browser(app), where, PASSWORD))


@pytest.mark.parametrize("where", [WEBSITE, API])
def test_session_of_a_sign_in_that_a_recovery_overtook_is_dead(
    hub: Hub, monkeypatch: pytest.MonkeyPatch, where: str
) -> None:
    app = hub.start()
    new_owner, late = quiet_browser(app), quiet_browser(app)
    create = SessionService.create

    def overtaken(self: SessionService, **kwargs: Any) -> Any:
        monkeypatch.setattr(SessionService, "create", create)
        recover_and_open(app.state.vault, hub.recovery_key)
        assert post_password(new_owner, API, NEW_PASSWORD).status_code == 200
        return create(self, **kwargs)

    monkeypatch.setattr(SessionService, "create", overtaken)
    post_password(late, where, PASSWORD)
    assert late.get("/api/v1/entries").status_code == 401, "the replaced password works"
    assert new_owner.get("/api/v1/entries").status_code == 200, "the new session ended"


def test_old_password_is_no_fresh_confirmation_after_a_change_meanwhile(
    hub: Hub, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = hub.start()
    client = quiet_browser(app)
    csrf = sign_in(client)
    during_the_next_hash(
        monkeypatch, lambda: app.state.vault.change_password(PASSWORD, NEW_PASSWORD)
    )
    late = client.post("/api/v1/auth/reauth", headers=csrf, json={"password": PASSWORD})
    assert late.status_code == 401, late.text


# ---- 6. busy and closed databases ----------------------------------------------


BUSY = "Another process is using the database. Wait a moment and try again."


@pytest.fixture()
def other_process(hub: Hub, monkeypatch: pytest.MonkeyPatch) -> Iterator[Any]:
    """A second connection that can hold the database."""
    without_waiting(monkeypatch)
    conn = hub.vault()._require_unlocked().conn
    yield conn
    conn.close()


@pytest.mark.parametrize("hold", ["BEGIN EXCLUSIVE", "BEGIN IMMEDIATE"])
@pytest.mark.parametrize("where", [WEBSITE, API])
def test_sign_in_while_the_database_is_busy(
    hub: Hub, other_process: Any, where: str, hold: str
) -> None:
    app = hub.start()
    app.state.vault.lock()
    client = quiet_browser(app)
    other_process.execute(hold)
    response = post_password(client, where, PASSWORD)
    assert response.status_code == 503, response.text
    assert BUSY in response.text and "Check the password" not in response.text
    if where == API:
        assert response.json()["error"]["code"] == "DB_BUSY"
    assert "set-cookie" not in response.headers
    assert app.state.vault.locked and app.state.vault._db is None
    other_process.rollback()
    assert post_password(client, where, PASSWORD).status_code in (200, 303)


def agent_tool_call(
    app: Any, token: str, tool: str = "search", arguments: dict[str, Any] | None = None
) -> str:
    """One raw tool call, so the HTTP answer of the hub itself is visible."""
    headers = {
        "authorization": f"Bearer {token}",
        "accept": "application/json, text/event-stream",
    }
    start = {
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "synthetic", "version": "1"},
        },
    }
    call = {
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {"name": tool, "arguments": arguments or {"query": "synthetic"}},
    }
    with TestClient(app, raise_server_exceptions=False) as client:
        first = client.post("/mcp", headers=headers, json=start)
        assert first.status_code == 200, first.text
        headers["mcp-session-id"] = first.headers["mcp-session-id"]
        headers["mcp-protocol-version"] = "2025-06-18"
        answer = client.post("/mcp", headers=headers, json=call)
        assert answer.status_code == 200, answer.text
        return first.text + answer.text


def test_open_vault_with_a_busy_database(hub: Hub, other_process: Any) -> None:
    app = hub.start()
    client = quiet_browser(app)
    sign_in(client)
    app.state.settings.update(server_instructions="SYNTHETIC OWNER TEXT")
    other_process.execute("BEGIN EXCLUSIVE")
    for path in ("/api/v1/entries", "/api/v1/auth/status"):
        answer = client.get(path)
        assert (answer.status_code, answer.json()["error"]["code"]) == (503, "DB_BUSY")
        assert answer.json()["error"]["message"] == BUSY
    page = client.get("/entries", headers=HTML)
    assert page.status_code == 503 and "text/html" in page.headers["content-type"]
    assert BUSY in page.text
    over_mcp = agent_tool_call(app, hub.agent_token)
    assert f"DB_BUSY: {BUSY}" in over_mcp
    # The token could not be checked, so the caller gets no text of the owner.
    assert "SYNTHETIC OWNER TEXT" not in over_mcp
    other_process.rollback()
    assert client.get("/api/v1/entries").status_code == 200
    assert "Synthetic API" in agent_tool_call(hub.start(), hub.agent_token)


def test_busy_database_does_not_use_up_a_deposit(hub: Hub) -> None:
    app = hub.start()
    vault = app.state.vault
    token, _raw = vault.create_token(
        "synthetic writer", entry_scope="all_active", grants=["rotate_secret"]
    )
    issued = app.state.hub.maintenance.issue_deposit(
        token=token, action="rotate_secret", source_ip="127.0.0.1", entry_ref=hub.entry.id,
        expected_revision=hub.entry.revision, target_field="token",
    )
    real = vault._db.conn

    class BusyOnce:
        failed = False

        def __getattr__(self, name: str) -> Any:
            return getattr(real, name)

        def commit(self) -> None:
            if not self.failed:
                self.failed = True
                error = sqlcipher3.OperationalError("database is locked")
                error.sqlite_errorcode = sqlcipher3.SQLITE_BUSY
                raise error
            real.commit()

    vault._db.conn = BusyOnce()
    client = quiet_browser(app)
    first = client.post(issued.path, json={"value": "synthetic rotated"})
    assert (first.status_code, first.json()["error"]["code"]) == (503, "DB_BUSY")
    assert client.post(issued.path, json={"value": "synthetic rotated"}).status_code == 200


def test_request_that_meets_lock_gets_the_locked_answer(
    hub: Hub, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = hub.start()
    vault = app.state.vault
    client = quiet_browser(app)

    def locked_meanwhile(real: Callable[..., Any]) -> Callable[..., Any]:
        def call(*args: Any, **kwargs: Any) -> Any:
            vault.lock()  # the caller already holds the database object
            return real(*args, **kwargs)

        return call

    monkeypatch.setattr(EntryStore, "list_entries", locked_meanwhile(EntryStore.list_entries))
    monkeypatch.setattr(SearchIndex, "search", locked_meanwhile(SearchIndex.search))
    sign_in(client)
    answer = client.get("/api/v1/entries")
    assert (answer.status_code, answer.json()["error"]["code"]) == (423, "HUB_LOCKED")
    sign_in(client)
    page = client.get("/entries", headers=HTML)
    assert page.status_code == 423 and "Vault is locked" in page.text
    assert "text/html" in page.headers["content-type"]
    sign_in(client)
    assert "HUB_LOCKED: Vault is locked" in agent_tool_call(app, hub.agent_token)


def test_other_database_errors_are_not_called_busy(
    hub: Hub, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = quiet_browser(hub.start())
    sign_in(client)

    def broken(self: EntryStore, **kwargs: Any) -> Any:
        with self.db.use():
            raise sqlcipher3.OperationalError("synthetic failure: disk I/O error")

    monkeypatch.setattr(EntryStore, "list_entries", broken)
    answer = client.get("/api/v1/entries")
    assert (answer.status_code, answer.json()["error"]["code"]) == (500, "HUB_ERROR")


# ---- 7. an action that already ran is never offered again -----------------------


REMOTE_OUTPUT = "SYNTHETIC REMOTE OUTPUT"
MCP = "mcp"


class Remote:
    """The other host. ``when_reached`` runs at the moment the action arrives."""

    def __init__(self, hub: Hub, monkeypatch: pytest.MonkeyPatch, how_it_ends: str) -> None:
        self.hub, self.how_it_ends = hub, how_it_ends
        self.when_reached: Callable[[], None] = lambda: None
        self.reached = 0
        vault = hub.vault()
        self.api_entry = vault.create_entry(
            name="Synthetic write API",
            entry_type="api_key_or_token",
            fields=[
                {"label": "service", "kind": "plain", "value": "Synthetic"},
                {"label": "base_url", "kind": "plain", "value": "https://api.example.test"},
                {"label": "allow_writes", "kind": "plain", "value": "true"},
                {"label": "token", "kind": "secret", "value": CANARY},
            ],
        )
        self.ssh_entry = vault.create_entry(
            name="Synthetic SSH",
            entry_type="ssh_access",
            fields=[
                {"label": "host", "kind": "plain", "value": "ssh.example.test"},
                {"label": "username", "kind": "plain", "value": "synthetic"},
                {"label": "private_key", "kind": "secret", "value": CANARY},
            ],
        )
        monkeypatch.setattr(
            "password_hub.api_call.httpx.AsyncClient",
            lambda **kwargs: HttpClient(transport=httpx.MockTransport(self.http), **kwargs),
        )

        async def connect(engine: SshEngine, entry: Any, **kwargs: Any) -> Any:
            if self.how_it_ends == "never reached":
                self.when_reached()
                raise OperationFailedError("SSH connection failed")
            return self, "synthetic host key", "SHA256:synthetic", True

        monkeypatch.setattr(SshEngine, "_connect", connect)

    def arrive(self) -> None:
        self.reached += 1
        self.when_reached()

    def http(self, request: httpx.Request) -> httpx.Response:
        self.arrive()
        if self.how_it_ends == "never reached":
            raise httpx.ConnectError("synthetic refusal", request=request)
        if self.how_it_ends == "no connection":
            raise httpx.ConnectTimeout("synthetic timeout", request=request)
        if self.how_it_ends == "connection lost":
            raise httpx.ReadTimeout("synthetic timeout", request=request)
        return httpx.Response(200, text=REMOTE_OUTPUT)

    async def run(self, command: str, **kwargs: Any) -> Any:
        self.arrive()
        if self.how_it_ends == "connection lost":
            raise asyncssh.ConnectionLost("synthetic loss")
        return SimpleNamespace(exit_status=0, stdout=REMOTE_OUTPUT.encode(), stderr=b"")

    def close(self) -> None:
        pass

    async def wait_closed(self) -> None:
        pass

    def ask(self, app: Any, action: str, where: str) -> str:
        """Ask the hub for the action. Returns the text that the caller reads."""
        ssh = action == "ssh_run"
        entry = self.ssh_entry if ssh else self.api_entry
        wanted = {"command": "synthetic"} if ssh else {"method": "POST", "body": "x"}
        if where == MCP:
            arguments = {"entry": entry.name, **wanted}
            return agent_tool_call(app, self.hub.agent_token, action, arguments)
        client = quiet_browser(app)
        csrf = sign_in(client)
        route = "ssh-run" if ssh else "api-call"
        answer = client.post(f"/api/v1/entries/{entry.id}/{route}", headers=csrf, json=wanted)
        code = answer.json()["error"]["code"]
        assert answer.status_code == {"DB_BUSY": 503, "HUB_LOCKED": 423}.get(code, 500)
        return answer.text


def stop_recording(app: Any, conn: Any, failure: str) -> Callable[[], None]:
    def stop() -> None:
        if failure == "busy":
            conn.execute("BEGIN EXCLUSIVE")
        elif failure == "lock":
            app.state.vault.lock()
        else:
            conn.execute(
                "CREATE TRIGGER synthetic_block BEFORE INSERT ON activity "
                "BEGIN SELECT RAISE(ABORT, 'synthetic failure: disk is full'); END"
            )

    return stop


@pytest.mark.parametrize("how_it_ends", ["finished", "connection lost"])
@pytest.mark.parametrize("failure", ["busy", "lock", "disk full"])
@pytest.mark.parametrize("where", [MCP, API])
@pytest.mark.parametrize("action", ["call_api", "ssh_run"])
def test_action_that_ran_is_never_offered_again(
    hub: Hub,
    other_process: Any,
    monkeypatch: pytest.MonkeyPatch,
    action: str,
    where: str,
    failure: str,
    how_it_ends: str,
) -> None:
    remote = Remote(hub, monkeypatch, how_it_ends)
    app = hub.start()
    remote.when_reached = stop_recording(app, other_process, failure)
    text = remote.ask(app, action, where)
    assert remote.reached == 1
    assert "ACTION_NOT_RECORDED" in text, text
    assert "Do not repeat it before you check the result" in text
    assert ("The action already ran" in text) is (how_it_ends == "finished")
    assert ("It may have run" in text) is (how_it_ends == "connection lost")
    for wrong in ("try again", "DB_BUSY", "HUB_LOCKED", "synthetic failure", REMOTE_OUTPUT):
        assert wrong not in text


@pytest.mark.parametrize(("failure", "code"), [("busy", "DB_BUSY"), ("lock", "HUB_LOCKED")])
@pytest.mark.parametrize("where", [MCP, API])
@pytest.mark.parametrize(
    ("action", "how_it_ends"),
    [("call_api", "never reached"), ("call_api", "no connection"), ("ssh_run", "never reached")],
)
def test_action_that_never_started_may_be_tried_again(
    hub: Hub,
    other_process: Any,
    monkeypatch: pytest.MonkeyPatch,
    action: str,
    where: str,
    failure: str,
    code: str,
    how_it_ends: str,
) -> None:
    remote = Remote(hub, monkeypatch, how_it_ends)
    app = hub.start()
    remote.when_reached = stop_recording(app, other_process, failure)
    text = remote.ask(app, action, where)
    assert code in text and "ACTION_NOT_RECORDED" not in text


def busy_once_when_recording(monkeypatch: pytest.MonkeyPatch, action: str) -> None:
    record = ActivityLog.record

    def busy(self: ActivityLog, name: str, *args: Any, **kwargs: Any) -> int:
        if name == action:
            monkeypatch.setattr(ActivityLog, "record", record)
            raise DatabaseBusyError()
        return record(self, name, *args, **kwargs)

    monkeypatch.setattr(ActivityLog, "record", busy)


def test_fetch_link_still_works_after_a_busy_answer(
    hub: Hub, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = hub.start()
    vault = app.state.vault
    vault.update_entry(hub.entry.id, expected_revision=1, allowed_modes={"hub", "fetch"})
    arguments = {"entry": "Synthetic API", "field": "token", "shell": "bash"}

    busy_once_when_recording(monkeypatch, "link_issued")
    assert "DB_BUSY" in agent_tool_call(app, hub.agent_token, "use_secret", arguments)
    links = vault._require_unlocked().query("SELECT * FROM fetch_links")
    assert links == [], "the answer was busy, but a link exists"

    token = vault.verify_token(hub.agent_token)
    link = app.state.fetch_links.issue(
        entry_id=hub.entry.id, field_label="token", token_id=token.id, source_ip="127.0.0.1"
    )
    busy_once_when_recording(monkeypatch, "link_redeemed")
    client = quiet_browser(app)
    first = client.get(link.path)
    assert (first.status_code, first.json()["error"]["code"]) == (503, "DB_BUSY")
    assert CANARY not in first.text
    second = client.get(link.path)
    assert (second.status_code, second.text) == (200, CANARY), "the link was used up"
    assert client.get(link.path).status_code == 410


def test_connection_test_can_be_repeated_after_a_busy_answer(
    hub: Hub, monkeypatch: pytest.MonkeyPatch
) -> None:
    remote = Remote(hub, monkeypatch, "finished")
    client = quiet_browser(hub.start())
    csrf = sign_in(client)
    route = f"/api/v1/entries/{remote.ssh_entry.id}/ssh/test-connection"
    busy_once_when_recording(monkeypatch, "test_connection")
    answers = [client.post(route, headers=csrf) for _ in range(2)]
    assert [answer.status_code for answer in answers] == [503, 200], answers[-1].text
    assert answers[-1].json()["host_key_fingerprint"] == "SHA256:synthetic"


# ---- 8. setup, recovery or password change beside a restore ---------------------


def restore_meanwhile(data: bytes, path: Path, *, replace: bool) -> bool:
    """Another thread restores now, unless it would have to wait. True if it did."""
    done: list[bool] = []

    def attempt() -> None:
        if backup_module._RESTORE_LOCK.acquire(blocking=False):
            try:
                restore_now(data, path, replace=replace)
                done.append(True)
            finally:
                backup_module._RESTORE_LOCK.release()

    thread = threading.Thread(target=attempt)
    thread.start()
    thread.join()
    return bool(done)


def restore_now(data: bytes, path: Path, *, replace: bool) -> None:
    backup_module.restore_backup(data, path, password=PASSWORD, allow_replace=replace)


def opens_with(path: Path, password: str) -> list[str]:
    vault = Vault(path)
    vault.unlock(password)
    names = [entry.name for entry in vault.list_entries()]
    vault.lock()
    return names


@pytest.mark.parametrize(
    ("during_the_hash", "setup_fails"), [(True, False), (True, True), (False, True)]
)
def test_restore_that_overlaps_a_setup_is_never_destroyed(
    hub: Hub,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    during_the_hash: bool,
    setup_fails: bool,
) -> None:
    data = hub.vault().create_backup()
    target = tmp_path / "new" / "vault.db"
    target.parent.mkdir()
    restored: list[bool] = []
    if during_the_hash:
        during_the_next_hash(
            monkeypatch, lambda: restored.append(restore_meanwhile(data, target, replace=False))
        )
    with monkeypatch.context() as patched:
        if setup_fails:

            def disk_full(*args: Any) -> Any:
                # Setup has made its files and will remove them.
                restored.append(restore_meanwhile(data, target, replace=True))
                raise sqlcipher3.OperationalError("synthetic failure: disk is full")

            patched.setattr(vault_module, "Database", disk_full)
        try:
            Vault.create(target, NEW_PASSWORD)[0].lock()
            created = True
        except (HubError, sqlcipher3.OperationalError):
            created = False
    if created:
        assert restored == [False], "the restore finished, but the setup went on"
        assert opens_with(target, NEW_PASSWORD) == []
        with pytest.raises(HubError) as refusal:
            restore_now(data, target, replace=False)
        assert refusal.value.code == "CONFIRM_REQUIRED"
        return
    if not any(restored):
        assert list(target.parent.iterdir()) == []
        restore_now(data, target, replace=False)
    assert opens_with(target, PASSWORD) == ["Synthetic API"], "the restored vault is destroyed"


@pytest.mark.parametrize("appears", ["both", "database", "keys"])
def test_setup_never_touches_files_that_it_did_not_make(
    hub: Hub, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, appears: str
) -> None:
    target = tmp_path / "new" / "vault.db"
    target.parent.mkdir()

    def other_program() -> None:  # it does not know the locks of this process
        if appears != "keys":
            shutil.copy(hub.db_path, target)
        if appears != "database":
            shutil.copy(keyring_of(hub), str(target) + ".keyring.json")

    during_the_next_hash(monkeypatch, other_program)
    with pytest.raises(HubError):
        Vault.create(target, NEW_PASSWORD)
    expected = {
        "vault.db": hub.db_path.read_bytes(),
        "vault.db.keyring.json": keyring_of(hub).read_bytes(),
    }
    if appears == "database":
        del expected["vault.db.keyring.json"]
    if appears == "keys":
        del expected["vault.db"]
    assert {path.name: path.read_bytes() for path in target.parent.iterdir()} == expected


@pytest.mark.parametrize("change", ["recover", "change password"])
def test_restore_that_overlaps_new_keys_gets_its_own_keys(
    hub: Hub, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    other, _key = Vault.create(tmp_path / "other.db", PASSWORD)
    other.create_entry(name="Restored entry", entry_type="other", fields=[])
    data = other.create_backup()
    vault = hub.vault()
    checked = Vault._is_current
    restored: list[bool] = []

    def check(self: Vault, keyring: Any) -> bool:
        current = checked(self, keyring)
        monkeypatch.setattr(Vault, "_is_current", checked)
        restored.append(restore_meanwhile(data, hub.db_path, replace=True))
        return current

    monkeypatch.setattr(Vault, "_is_current", check)
    if change == "recover":
        vault.lock()
        vault.recover(hub.recovery_key, NEW_PASSWORD)
    else:
        vault.change_password(PASSWORD, NEW_PASSWORD)
        vault.lock()
    if restored == [False]:
        assert opens_with(hub.db_path, NEW_PASSWORD) == ["Synthetic API"]
        restore_now(data, hub.db_path, replace=True)
    assert opens_with(hub.db_path, PASSWORD) == ["Restored entry"]


def test_lock_never_waits_for_the_activity_record_of_a_recovery(
    hub: Hub, monkeypatch: pytest.MonkeyPatch
) -> None:
    vault = hub.vault()
    record = ActivityLog.record
    free: list[bool] = []

    def probe() -> None:
        free.append(vault._state_lock.acquire(blocking=False))
        if free[-1]:
            vault._state_lock.release()

    def recorded(self: ActivityLog, *args: Any, **kwargs: Any) -> int:
        thread = threading.Thread(target=probe)
        thread.start()
        thread.join()
        return record(self, *args, **kwargs)

    monkeypatch.setattr(ActivityLog, "record", recorded)
    vault.recover(hub.recovery_key, NEW_PASSWORD)
    assert free == [True]


# ---- 9. a cancelled action is recorded -----------------------------------------


class SlowRemote(Remote):
    """The other host gets the action and never answers."""

    def __init__(self, hub: Hub, monkeypatch: pytest.MonkeyPatch) -> None:
        super().__init__(hub, monkeypatch, "finished")
        self.arrived = asyncio.Event()

        async def http(request: httpx.Request) -> httpx.Response:
            await self.never()
            raise AssertionError("the other host never answers")

        monkeypatch.setattr(
            "password_hub.api_call.httpx.AsyncClient",
            lambda **kwargs: HttpClient(transport=httpx.MockTransport(http), **kwargs),
        )

    async def never(self) -> Any:
        self.arrived.set()
        await asyncio.Event().wait()

    async def run(self, command: str, **kwargs: Any) -> Any:
        return await self.never()


def assert_cancelled_action_is_recorded(hub: Hub, app: Any, action: str, entry: Any) -> None:
    vault = app.state.vault
    token = vault.verify_token(hub.agent_token)
    rows = [event for event in vault.list_activity() if event.action == action]
    assert [(row.outcome, row.entry_id, row.token_id) for row in rows] == [
        ("error", entry.id, token.id)
    ]
    assert rows[0].source_address == "10.0.0.5"
    assert token.last_used_at and token.last_used_entry == entry.id
    assert vault.get_entry(entry.id).last_used_by_token == token.id


@pytest.mark.parametrize("record", ["works", "fails"])
@pytest.mark.parametrize("action", ["call_api", "ssh_run"])
def test_cancelled_action_is_recorded_and_stays_cancelled(
    hub: Hub, monkeypatch: pytest.MonkeyPatch, hub_log: Lines, action: str, record: str
) -> None:
    remote = SlowRemote(hub, monkeypatch)
    app = hub.start()
    token = app.state.vault.verify_token(hub.agent_token)
    entry = remote.ssh_entry if action == "ssh_run" else remote.api_entry

    async def scenario() -> None:
        if action == "ssh_run":
            call = SshEngine(app.state.vault).ssh_run(
                entry.id, "synthetic", token=token, source_address="10.0.0.5"
            )
        else:
            call = ApiCallEngine(app.state.vault).call_api(
                entry.id, token=token, source_address="10.0.0.5"
            )
        task = asyncio.create_task(call)
        await asyncio.wait_for(remote.arrived.wait(), 10)
        if record == "fails":
            busy_once_when_recording(monkeypatch, action)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(scenario())
    if record == "works":
        assert_cancelled_action_is_recorded(hub, app, action, entry)
    else:
        assert "without a complete record (DatabaseBusyError)" in logged_by(hub_log)


@pytest.mark.parametrize("mode", ["legacy", "2026-07-28"])
@pytest.mark.parametrize("action", ["call_api", "ssh_run"])
def test_agent_that_gives_up_leaves_a_record(
    hub: Hub, monkeypatch: pytest.MonkeyPatch, action: str, mode: str
) -> None:
    """The older protocol sends a cancel message, the newer one closes the connection."""
    remote = SlowRemote(hub, monkeypatch)
    app = hub.start()
    entry = remote.ssh_entry if action == "ssh_run" else remote.api_entry
    arguments = {"entry": entry.name}
    if action == "ssh_run":
        arguments["command"] = "synthetic"
    marked = EntryStore.mark_used

    async def scenario() -> None:
        recorded = asyncio.Event()

        def mark_used(self: EntryStore, *args: Any, **kwargs: Any) -> None:
            marked(self, *args, **kwargs)
            recorded.set()

        monkeypatch.setattr(EntryStore, "mark_used", mark_used)
        transport = httpx2.ASGITransport(app=app, client=("10.0.0.5", 5000))
        async with (
            app.router.lifespan_context(app),
            httpx2.AsyncClient(
                transport=transport,
                base_url="http://hub",
                headers={"Authorization": f"Bearer {hub.agent_token}"},
            ) as http_client,
            Client(
                streamable_http_client("http://hub/mcp", http_client=http_client), mode=mode
            ) as mcp,
        ):
            task = asyncio.create_task(mcp.call_tool(action, arguments))
            await asyncio.wait_for(remote.arrived.wait(), 10)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            await asyncio.wait_for(recorded.wait(), 3)
            found = str(await mcp.call_tool("search", {"query": "synthetic"}))
            assert "Synthetic API" in found, "the connection does not work any more"

    asyncio.run(scenario())
    assert_cancelled_action_is_recorded(hub, app, action, entry)


# ---- 10. "try again" is true: nothing was saved ---------------------------------


class Changes:
    """Every owner or agent change that has a record, on a vault with synthetic data."""

    def __init__(self, hub: Hub, vault: Vault) -> None:
        self.vault = vault
        self.entry = vault.create_entry(
            name="Synthetic SSH",
            entry_type="ssh_access",
            fields=[
                {"label": "host", "kind": "plain", "value": "ssh.example.test"},
                {"label": "username", "kind": "plain", "value": "synthetic"},
                {"label": "private_key", "kind": "secret", "value": "synthetic one"},
            ],
        )
        self.retired = vault.create_entry(name="Old", entry_type="other", fields=[])
        self.retired = vault.retire_entry(self.retired.id, expected_revision=1)
        self.token, _raw = vault.create_token(
            "synthetic helper",
            entry_scope="all_active",
            grants=["update_entry_metadata", "request_retirement"],
        )
        keys = HostKeyStore(vault)
        keys.record_verified(self.entry.id, "old key", "SHA256:old")
        keys.record_pending(self.entry.id, "new key", "SHA256:new")
        service = MaintenanceService(vault)
        asked = service.request_retirement(token=self.token, entry_ref=hub.entry.id)
        SettingsService(vault).get()  # the first read writes the defaults
        ssh = SshEngine(vault)
        ref, revision = self.entry.id, {"expected_revision": 1}
        private = asyncssh.generate_private_key("ssh-ed25519").export_private_key().decode()
        self.all: dict[str, Callable[[], Any]] = {
            "create entry": lambda: vault.create_entry(
                name="New", entry_type="other", fields=[]
            ),
            "edit entry": lambda: vault.update_entry(ref, description="new", **revision),
            "retire entry": lambda: vault.retire_entry(ref, **revision),
            "reactivate entry": lambda: vault.reactivate_entry(
                self.retired.id, expected_revision=2
            ),
            "restore version": lambda: vault.restore_version(
                ref, field_label="private_key", version=1, **revision
            ),
            "create token": lambda: vault.create_token("New", grants=["create_entry"]),
            "grants": lambda: vault.set_token_grants(
                self.token.id, {"create_entry": True, "request_retirement": False}
            ),
            "token end": lambda: vault.set_token_end(self.token.id, 30),
            "revoke token": lambda: vault.revoke_token(self.token.id),
            "import": lambda: vault.import_apply(
                [
                    ImportProposal(name=name, entry_type="other", description="", fields={})
                    for name in ("Imported one", "Imported two")
                ],
                confirm=True,
            ),
            "accept host key": lambda: asyncio.run(ssh.accept_new_host_key(ref)),
            "generate key": lambda: asyncio.run(ssh.generate_key(ref)),
            "import key": lambda: asyncio.run(ssh.import_key(ref, private)),
            "agent edit": lambda: service.update_entry_metadata(
                token=self.token, entry_ref=ref, patch={"description": "new"}, expected_revision=1
            ),
            "agent retirement request": lambda: service.request_retirement(
                token=self.token, entry_ref=ref
            ),
            "owner decision": lambda: service.decide_retirement(asked.id, approve=True),
            "settings": lambda: SettingsService(vault).update(link_lifetime_seconds=99),
        }

    def saved(self) -> dict[str, Any]:
        tables = self.vault._require_unlocked().dump_tables()
        # A refused agent change may leave its own "denied" row.
        del tables["activity"]
        return tables


CHANGES = [
    "create entry", "edit entry", "retire entry", "reactivate entry", "restore version",
    "create token", "grants", "token end", "revoke token", "import", "accept host key",
    "generate key", "import key", "agent edit", "agent retirement request", "owner decision",
    "settings",
]


@pytest.mark.parametrize("change", CHANGES)
def test_change_without_a_record_is_not_saved(
    hub: Hub, monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    changes = Changes(hub, hub.vault())
    assert set(changes.all) == set(CHANGES)
    before = changes.saved()
    record = ActivityLog.record
    for failing in range(1, 10):
        calls: list[str] = []

        def busy(
            self: ActivityLog,
            action: str,
            outcome: str,
            calls: list[str] = calls,
            failing: int = failing,
            **kwargs: Any,
        ) -> int:
            calls.append(action)
            if len(calls) == failing and outcome != "denied":
                raise DatabaseBusyError()
            return record(self, action, outcome, **kwargs)

        with monkeypatch.context() as patched:
            patched.setattr(ActivityLog, "record", busy)
            try:
                changes.all[change]()
                break
            except DatabaseBusyError:
                assert changes.saved() == before, f"busy at record {failing}, but saved"
    assert failing > 1 or change == "settings", "no record failed"
    assert changes.saved() != before


class BusyAfterCommit:
    """The database is busy for every read that follows the commit of a change."""

    def __init__(self, conn: Any, change: str) -> None:
        self._conn, self._change = conn, change
        self._changed = self._busy = False

    def __getattr__(self, name: str) -> Any:
        return getattr(self._conn, name)

    def execute(self, sql: str, *args: Any) -> Any:
        if self._busy:
            error = sqlcipher3.OperationalError("database is locked")
            error.sqlite_errorcode = sqlcipher3.SQLITE_BUSY
            raise error
        self._changed = self._changed or re.match(self._change, sql.strip()) is not None
        return self._conn.execute(sql, *args)

    def commit(self) -> None:
        self._conn.commit()
        self._busy = self._changed


@pytest.mark.parametrize("change", CHANGES)
def test_saved_change_is_never_answered_with_try_again(hub: Hub, change: str) -> None:
    vault = hub.vault()
    changes = Changes(hub, vault)
    db = vault._require_unlocked()
    before, real = changes.saved(), db.conn
    db.conn = BusyAfterCommit(real, "INSERT|UPDATE|DELETE")
    changes.all[change]()
    db.conn = real
    assert changes.saved() != before


@pytest.mark.parametrize(
    "change",
    ["token page", "import page", "ssh settings", "generate key", "decide", "approve", "reject"],
)
def test_saved_change_in_a_route_is_never_answered_with_try_again(
    hub: Hub, change: str
) -> None:
    app = hub.start()
    changes = Changes(hub, app.state.vault)
    client = quiet_browser(app)
    csrf = sign_in(client)
    db = app.state.vault._require_unlocked()
    asked = client.get("/api/v1/retirement-requests").json()["requests"][0]["id"]
    table = {"token page": "INSERT INTO agent_tokens", "import page": "INSERT INTO entries"}
    table |= dict.fromkeys(("decide", "approve", "reject"), "UPDATE retirement_requests")
    if change == "import page":
        proposal = ImportProposal(name="New", entry_type="other", description="", fields={})
        app.state.hub.import_proposals["synthetic"] = ([proposal], time.time())
    db.conn = BusyAfterCommit(db.conn, table.get(change, "UPDATE entries"))
    if change == "import page":
        form = {"csrf_token": csrf["X-CSRF-Token"], "confirm": "1", "type_0": "other"}
        page = client.post("/import/synthetic/confirm", data=form)
        assert page.status_code == 200 and "Import result" in page.text, page.text
        return
    if change == "token page":
        form = {"csrf_token": csrf["X-CSRF-Token"], "name": "synthetic new token"}
        page = client.post("/tokens", data=form)
        assert page.status_code == 201 and "gph_" in page.text, page.text
        return
    if change in ("decide", "approve", "reject"):
        answer = client.post(
            f"/api/v1/retirement-requests/{asked}/{change}", headers=csrf, json={"approve": True}
        )
        assert answer.status_code == 200, answer.text
        assert answer.json()["request"]["status"] == (
            "rejected" if change == "reject" else "approved"
        )
        return
    route = f"/api/v1/entries/{changes.entry.id}"
    if change == "ssh settings":
        body = {"expected_revision": 1, "allow_sudo": True}
        answer = client.patch(f"{route}/ssh-settings", headers=csrf, json=body)
    else:
        body = {"expected_revision": 1}
        answer = client.post(f"{route}/ssh/generate-key", headers=csrf, json=body)
    assert answer.status_code == 200, answer.text
    assert answer.json().get("revision", 2) == 2


def test_password_change_without_a_record_is_a_success(
    hub: Hub, monkeypatch: pytest.MonkeyPatch, hub_log: Lines
) -> None:
    client = quiet_browser(hub.start())
    csrf = sign_in(client)
    busy_once_when_recording(monkeypatch, "unlock")
    body = {"old_password": PASSWORD, "new_password": NEW_PASSWORD}
    answer = client.post("/api/v1/auth/change-password", headers=csrf, json=body)
    assert (answer.status_code, answer.json()) == (200, {"changed": True}), answer.text
    assert "missing in the activity log (DB_BUSY)" in logged_by(hub_log)
    assert post_password(client, API, PASSWORD).status_code == 401
    assert post_password(client, API, NEW_PASSWORD).status_code == 200


# ---- 11. smaller gaps ------------------------------------------------------------


@pytest.mark.parametrize("gone", ["database", "database and keys"])
def test_open_vault_without_its_file_is_not_a_first_run(hub: Hub, gone: str) -> None:
    app = hub.start()
    client = quiet_browser(app)
    sign_in(client)
    hub.db_path.unlink()
    if gone != "database":
        keyring_of(hub).unlink()
    assert client.get("/").headers["location"] == "/sign-in"
    assert client.get("/setup").headers["location"] == "/sign-in"
    if gone == "database":
        refused = post_password(client, WEBSITE, PASSWORD)
        assert refused.status_code == 409 and KEYS_ONLY in refused.text
    status = client.get("/api/v1/bootstrap/status").json()
    assert (status["configured"], status["bootstrap_allowed"]) == (True, False)
    setup = {"password": "x", "confirm_recovery_key_stored": "1"}
    assert client.post("/setup", data=setup).status_code == 409
    body = {"password": "x", "confirm_recovery_key_stored": True}
    assert client.post("/api/v1/bootstrap", json=body).status_code == 409
    stranger = quiet_browser(app).post(
        "/api/v1/backup/restore", content=b"x", headers={"X-Backup-Password": "x"}
    )
    assert stranger.status_code == 401, "a restore over an open vault needs its owner"
    assert not app.state.vault.locked


def test_unreadable_unfinished_write_does_not_stop_the_cleanup(
    hub: Hub, monkeypatch: pytest.MonkeyPatch
) -> None:
    copies = [hub.key_file.parent / f".tmp-{name}" for name in ("one", "two")]
    for copy in copies:
        copy.write_text(hub.key_hex)
    read = Path.read_bytes
    refused: list[Path] = []

    def refuse_first(self: Path) -> bytes:
        if self in copies and (not refused or self in refused):
            refused.append(self)
            raise PermissionError("synthetic failure")
        return read(self)

    monkeypatch.setattr(Path, "read_bytes", refuse_first)
    hub.vault().set_key_file_enabled(False)
    assert [copy for copy in copies if copy.exists()] == [refused[0]]


@pytest.mark.parametrize("where", [WEBSITE, API])
def test_lock_works_while_the_database_is_busy(
    hub: Hub, other_process: Any, where: str
) -> None:
    app = hub.start()
    client = quiet_browser(app)
    csrf = sign_in(client)
    other_process.execute("BEGIN IMMEDIATE")

    def lock(token: str) -> Any:
        if where == WEBSITE:
            return client.post("/lock", data={"csrf_token": token})
        return client.post("/api/v1/auth/lock", headers={"X-CSRF-Token": token})

    assert lock("wrong").status_code == 403
    assert not app.state.vault.locked
    answer = lock(csrf["X-CSRF-Token"])
    assert answer.status_code in (200, 303), answer.text
    assert app.state.vault.locked
    other_process.rollback()
    assert post_password(quiet_browser(app), API, PASSWORD).status_code == 200
    assert client.get("/api/v1/entries").status_code == 401


@pytest.mark.parametrize("where", [WEBSITE, API])
def test_session_belongs_to_the_vault_that_checked_the_password(
    hub: Hub, monkeypatch: pytest.MonkeyPatch, where: str
) -> None:
    app = hub.start()
    vault = app.state.vault
    unlock = vault.unlock

    def replaced_after_the_check(password: str) -> int:
        epoch = int(unlock(password))
        restored = Vault(hub.db_path)
        restored.unlock(PASSWORD)
        restored.session_epoch = epoch  # both count from the start of the process
        app.state.hub.replace_vault(restored)
        return epoch

    monkeypatch.setattr(vault, "unlock", replaced_after_the_check)
    client = quiet_browser(app)
    answer = post_password(client, where, PASSWORD)
    assert "set-cookie" not in answer.headers
    assert answer.status_code == 423, answer.text
    assert client.get("/api/v1/entries").status_code == 401


def test_recovery_on_a_replaced_vault_object_is_refused(hub: Hub) -> None:
    app = hub.start()
    old = app.state.vault
    before = keyring_of(hub).read_bytes()
    app.state.hub.replace_vault(Vault(hub.db_path))
    with pytest.raises(RecoveryError):
        old.recover(hub.recovery_key, NEW_PASSWORD)
    assert keyring_of(hub).read_bytes() == before


@pytest.mark.parametrize("where", [WEBSITE, API])
def test_lock_after_the_password_check_is_not_undone(
    hub: Hub, monkeypatch: pytest.MonkeyPatch, where: str
) -> None:
    app = hub.start()
    vault = app.state.vault
    finish = vault._finish_unlock

    def locked_first(*args: Any) -> int:
        vault.lock()
        return int(finish(*args))

    monkeypatch.setattr(vault, "_finish_unlock", locked_first)
    answer = post_password(quiet_browser(app), where, PASSWORD)
    assert answer.status_code == 423
    assert "The vault was locked at the same moment; sign in again" in answer.text
    assert vault.locked


def test_running_restore_is_not_called_unfinished(
    hub: Hub, monkeypatch: pytest.MonkeyPatch
) -> None:
    record = Path(str(hub.db_path) + ".restore.json")
    record.write_text("{}")

    class RestoreFinishes:
        """Whoever gets the lock finds that the running restore is done."""

        def __enter__(self) -> None:
            record.unlink()

        def __exit__(self, *args: Any) -> None:
            pass

    monkeypatch.setattr(backup_module, "_RESTORE_LOCK", RestoreFinishes())
    assert backup_module.restore_pending(hub.db_path) is False


@pytest.mark.parametrize("opened_by", ["key file", "password"])
def test_unfinished_write_of_a_key_file_is_removed_when_the_vault_opens(
    hub: Hub, opened_by: str
) -> None:
    unfinished = hub.key_file.parent / ".tmp-synthetic"
    unfinished.write_text(hub.key_hex)
    other = hub.key_file.parent / ".tmp-other"
    other.write_text("cd" * 32)
    if opened_by == "key file":
        assert not hub.start().state.vault.locked
    else:
        hub.vault()
    assert not unfinished.exists() and other.exists()
    assert hub.key_file.read_text() == hub.key_hex


LOGGED_IN_A_CONTAINER = """
import sys
import uvicorn
from fastapi.testclient import TestClient
from password_hub.activity import ActivityLog
from password_hub.app import create_full_app_from_env
from password_hub.operations import RemoteAction

uvicorn.Config(create_full_app_from_env, factory=True)  # sets up logging as at a real start
app = create_full_app_from_env()
vault = app.state.vault
password, recovery_key = sys.argv[1:]
vault.unlock(password)

def broken(*args, **kwargs):
    raise RuntimeError("synthetic private text")

ActivityLog.record = broken
action = RemoteAction(sent=True)
try:
    with action.recording():
        broken()
except Exception:
    pass
with action.recording_cancelled():
    broken()
vault.change_password(password, "synthetic other password")
vault.recover(recovery_key, "synthetic third password")
type(vault).first_run = property(broken)
# An error that leaves the app would be logged by uvicorn with its text.
answer = TestClient(app).get("/api/v1/auth/status")
assert answer.status_code == 500 and "synthetic" not in answer.text
assert answer.headers["x-content-type-options"] == "nosniff"
"""


def test_warnings_reach_the_log_of_a_real_start(hub: Hub) -> None:
    source = Path(vault_module.__file__).parent.parent
    result = subprocess.run(
        [sys.executable, "-W", "ignore", "-c", LOGGED_IN_A_CONTAINER, PASSWORD, hub.recovery_key],
        capture_output=True, text=True, check=False, timeout=60,
        env={**os.environ, "PYTHONPATH": str(source), "GPH_SECURE_COOKIES": "0"},
    )
    assert result.returncode == 0, result.stderr
    for line, times in (
        ("An action ran without a complete record (RuntimeError)", 2),
        ("The password change is complete, but it is missing in the activity log", 1),
        ("The recovery is complete, but it is missing in the activity log", 1),
        ("Unhandled API error: RuntimeError", 1),
        ("Hub start: ", 1),
    ):
        assert result.stderr.count(line) == times, result.stderr
    for value in ("synthetic", hub.key_hex, hub.recovery_key):
        assert value not in result.stderr


def test_address_that_python_cannot_read_is_refused_without_its_text(
    hub: Hub, hub_log: Lines
) -> None:
    client = browser(hub.start())
    csrf = sign_in(client)
    # The full-width sign makes urlsplit raise an error that quotes the whole address.
    address = f"https://admin:{CANARY}\uff20api.example.test/"
    answer = client.patch(
        f"/api/v1/entries/{hub.entry.id}/api-settings",
        headers=csrf, json={"expected_revision": hub.entry.revision, "base_url": address},
    )
    assert answer.status_code == 400 and answer.json()["error"]["code"] == "VALIDATION_ERROR"
    assert CANARY not in answer.text
    assert CANARY not in "".join(r.getMessage() for r in hub_log.records)
