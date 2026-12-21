"""A full disk, the log of unexpected errors, files of a stopped restore, backup names.

What the hub cannot arrange by itself is real here where possible: a hub process with its
own log, processes that are killed in the middle of a restore, and a file system without
space.
"""

from __future__ import annotations

import contextlib
import errno
import fcntl
import io
import itertools
import logging
import os
import re
import signal
import socket
import subprocess
import sys
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
import sqlcipher3
import test_automatic_backup as automatic_backup
import test_automatic_open as automatic
from test_automatic_backup import HUB_ID, START, Night, opens
from test_automatic_open import CANARY, PASSWORD, Hub, browser, sign_in
from test_recovery_and_restart_gaps import (
    HTML,
    NEW_PASSWORD,
    agent_tool_call,
    everything_in,
    quiet_browser,
)

import password_hub.backup_job as job_module
import password_hub.vault as vault_module
import password_hub.website as website_module
from password_hub import Vault
from password_hub.backup import restore_backup
from password_hub.backup_job import file_name, files_to_delete, time_for_new_name
from password_hub.db import disk_error
from password_hub.errors import (
    BackupError,
    DatabaseBusyError,
    HubError,
    HubLockedError,
    VaultDiskError,
    keep_error_text_out_of_the_log,
    type_and_place,
)
from password_hub.hub_state import AppConfig, HubState
from password_hub.keyring import keyring_path
from password_hub.models import ImportProposal
from password_hub.settings import SettingsService

hub = automatic.hub
night = automatic_backup.night

SOURCE = Path(vault_module.__file__).parent.parent


def python(*arguments: str, **environment: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-W", "ignore", *arguments],
        capture_output=True, text=True, check=False, timeout=60,
        env={**os.environ, "PYTHONPATH": str(SOURCE), **environment},
    )


# ---- 1. the log of a real process ------------------------------------------------

BROKEN_HUB = '''
import asyncio
import gc

from starlette.responses import StreamingResponse

from password_hub.api_call import ApiCallEngine
from password_hub.app import create_full_app_from_env
from password_hub.search import SearchIndex
from password_hub.ssh_ops import SshEngine
from password_hub.vault import Vault

TEXT = "https://admin:SYNTH_CANARY_LOG@api.example.test"


def broken(*args, **kwargs):
    raise RuntimeError(TEXT)


async def broken_task():
    raise RuntimeError(TEXT)


async def execute(self, entry, label, *, path, **kwargs):
    if path == "/task":
        asyncio.get_running_loop().create_task(broken_task())
        await asyncio.sleep(0.05)
        gc.collect()
    if path == "/slow":
        await asyncio.sleep(1)
    broken()


def verify_token(self, raw_token, **kwargs):
    return broken() if raw_token == "broken" else real_verify(self, raw_token, **kwargs)


async def stream():
    yield b"x"
    broken()


real_verify = Vault.verify_token
Vault.verify_token = verify_token
SearchIndex.search = broken
ApiCallEngine._execute = execute
SshEngine._load_key = broken


def app():
    app = create_full_app_from_env()
    app.add_route("/stream", lambda request: StreamingResponse(stream()))
    return app
'''


def test_log_of_a_real_hub_never_has_the_text_of_an_error(hub: Hub, tmp_path: Path) -> None:
    ssh = hub.vault().create_entry(
        name="Synthetic SSH", entry_type="ssh_access",
        fields=[
            {"label": "host", "kind": "plain", "value": "127.0.0.1"},
            {"label": "username", "kind": "plain", "value": "synthetic"},
            {"label": "private_key", "kind": "secret", "value": CANARY},
        ],
    )
    (tmp_path / "broken_hub.py").write_text(BROKEN_HUB)
    log = tmp_path / "log"
    with log.open("wb") as stderr:
        process = subprocess.Popen(
            [sys.executable, "-W", "ignore", "-m", "uvicorn", "--factory", "broken_hub:app",
             "--host", "127.0.0.1", "--port", "0", "--no-access-log"],
            stdout=stderr, stderr=stderr,
            env={**os.environ, "PYTHONPATH": f"{SOURCE}:{tmp_path}"},
        )
    try:
        for _ in range(300):
            if found := re.search(r"running on (http://[0-9.:]+)", log.read_text()):
                break
            time.sleep(0.1)
        assert found, log.read_text()
        headers = {
            "authorization": f"Bearer {hub.agent_token}",
            "accept": "application/json, text/event-stream",
        }
        ids = itertools.count(1)
        with httpx.Client(base_url=found[1], headers=headers, trust_env=False) as client:

            def rpc(method: str, params: dict[str, Any], **options: Any) -> httpx.Response:
                body = {"jsonrpc": "2.0", "id": next(ids), "method": method, "params": params}
                return client.post("/mcp", json=body, **options)

            start = {
                "protocolVersion": "2025-06-18", "capabilities": {},
                "clientInfo": {"name": "synthetic", "version": "1"},
            }
            refused = rpc("initialize", start, headers={"authorization": "Bearer broken"})
            assert (refused.status_code, refused.json()["error"]["code"]) == (500, "HUB_ERROR")
            client.headers["mcp-session-id"] = rpc("initialize", start).headers["mcp-session-id"]

            def tool(name: str, **arguments: Any) -> str:
                answer = rpc("tools/call", {"name": name, "arguments": arguments})
                result = answer.json()["result"]
                assert result["isError"] is True
                return str(result["content"][0]["text"])

            api = hub.entry.name
            answers = {
                "Error executing tool search": tool("search", query="x"),
                "API call failed": tool("call_api", entry=api, path="/x"),
                "API call failed ": tool("call_api", entry=api, path="/task"),
                "SSH command failed": tool("ssh_run", entry=ssh.name, command="true"),
            }
            for text, answer in answers.items():
                assert text.strip() in answer and "SYNTH_CANARY" not in answer
            slow = {"name": "call_api", "arguments": {"entry": api, "path": "/slow"}}

            def until_given_up() -> None:
                with contextlib.suppress(httpx.TimeoutException):
                    rpc("tools/call", slow, timeout=0.5)

            def cancel() -> None:
                parameters = {"requestId": next(ids) - 1}
                body = {"jsonrpc": "2.0", "method": "notifications/cancelled"}
                client.post("/mcp", json={**body, "params": parameters})

            for end in (lambda: None, cancel, lambda: client.delete("/mcp")):
                in_flight = threading.Thread(target=until_given_up)
                in_flight.start()
                time.sleep(0.2)
                end()
                in_flight.join(10)
            client.get("/stream")  # fails after the answer began, so uvicorn logs it
            time.sleep(1.2)
    finally:
        process.terminate()
        try:
            process.wait(20)
        finally:
            process.kill()  # does nothing if it has ended
    text = log.read_text()
    for line in (
        "Unhandled API error: RuntimeError",
        "Tool 'search' raised an unexpected exception: RuntimeError",
        "Unexpected error in call_api: RuntimeError",
        "Unexpected error in ssh_run: RuntimeError",
        "Task exception was never retrieved: RuntimeError",
        "Exception in ASGI application: RuntimeError",
    ):
        assert f"{line} at " in text, text
    assert "SYNTH_CANARY" not in text and "Traceback" not in text, text


BROKEN_START = f'''
from contextlib import asynccontextmanager
from password_hub.app import create_full_app_from_env

def app():
    hub = create_full_app_from_env()
    inner = hub.router.lifespan_context

    @asynccontextmanager
    async def lifespan(_app):
        async with inner(_app) as state:
            if %r == "start":
                raise RuntimeError("synthetic {CANARY}\\nhunter2: {CANARY}")
            yield state
            raise RuntimeError("synthetic {CANARY}\\nhunter2: {CANARY}")

    hub.router.lifespan_context = lifespan
    return hub
'''


@pytest.mark.parametrize("moment", ["start", "stop"])
def test_error_at_start_or_stop_is_logged_without_its_text(
    hub: Hub, tmp_path: Path, moment: str
) -> None:
    (tmp_path / "broken_start.py").write_text(BROKEN_START % moment)
    log = tmp_path / "log"
    with log.open("wb") as output:
        process = subprocess.Popen(
            [sys.executable, "-W", "ignore", "-m", "uvicorn", "--factory", "broken_start:app",
             "--host", "127.0.0.1", "--port", "0"],
            stdout=output, stderr=output,
            env={**os.environ, "PYTHONPATH": f"{SOURCE}:{tmp_path}"},
        )
    try:
        for _ in range(300):
            if process.poll() is not None or "running on" in log.read_text():
                break
            time.sleep(0.1)
        process.terminate()
        process.wait(20)
    finally:
        process.kill()
    text = log.read_text()
    assert "Error at start or stop: RuntimeError" in text, text
    for hidden in ("SYNTH_CANARY", "hunter2", "Traceback"):
        assert hidden not in text, text


def test_stop_ends_in_time_and_records_a_command_that_still_runs(
    hub: Hub, tmp_path: Path
) -> None:
    """With the real entrypoint, an agent that stays connected and another host that hangs."""
    other_host = socket.create_server(("127.0.0.1", 0))
    vault = hub.vault()
    entry = vault.create_entry(
        name="Synthetic slow API", entry_type="api_key_or_token",
        fields=[
            {"label": "service", "kind": "plain", "value": "Synthetic"},
            {"label": "base_url", "kind": "plain",
             "value": f"http://127.0.0.1:{other_host.getsockname()[1]}"},
            {"label": "token", "kind": "secret", "value": CANARY},
        ],
    )
    vault.lock()
    log = tmp_path / "log"
    with log.open("wb") as output:
        process = subprocess.Popen(
            ["bash", str(SOURCE.parent / "packaging" / "entrypoint.sh")],
            stdout=output, stderr=output,
            env={
                **os.environ, "PYTHONPATH": str(SOURCE), "GPH_PYTHON": sys.executable,
                "GPH_HOST": "127.0.0.1", "GPH_PORT": "0", "GPH_SECURE_COOKIES": "1",
            },
        )
    try:
        for _ in range(300):
            if found := re.search(r"running on (https://[0-9.:]+)", log.read_text()):
                break
            time.sleep(0.1)
        assert found, log.read_text()
        headers = {
            "authorization": f"Bearer {hub.agent_token}",
            "accept": "application/json, text/event-stream",
        }
        with httpx.Client(
            base_url=found[1], headers=headers, trust_env=False, verify=False, timeout=30
        ) as client:

            def rpc(method: str, params: dict[str, Any]) -> httpx.Response:
                body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
                return client.post("/mcp", json=body)

            start = {
                "protocolVersion": "2025-06-18", "capabilities": {},
                "clientInfo": {"name": "synthetic", "version": "1"},
            }
            client.headers["mcp-session-id"] = rpc("initialize", start).headers["mcp-session-id"]

            def listen() -> None:
                with contextlib.suppress(httpx.HTTPError), client.stream("GET", "/mcp") as stream:
                    stream.read()

            def slow_call() -> None:
                with contextlib.suppress(httpx.HTTPError):
                    rpc("tools/call", {"name": "call_api", "arguments": {
                        "entry": entry.name, "path": "/slow"}})

            threads = [threading.Thread(target=work) for work in (listen, slow_call)]
            for thread in threads:
                thread.start()
            other_host.settimeout(10)
            connection, _ = other_host.accept()
            assert connection.recv(1)  # the command arrived, and no answer comes
            began = time.monotonic()
            process.terminate()
            process.wait(20)
            assert time.monotonic() - began < 8, "docker would have killed it at 10 seconds"
            for thread in threads:
                thread.join()
            connection.close()
    finally:
        process.kill()
        other_host.close()
    assert process.returncode in (0, -signal.SIGTERM), log.read_text()
    records = [
        (event.action, event.outcome) for event in hub.vault().list_activity(limit=20)
    ]
    assert ("call_api", "error") in records, records
    assert "Traceback" not in log.read_text() and CANARY not in log.read_text()


def test_place_of_an_error_that_is_wrapped_in_any_way() -> None:
    first, second = ValueError("a"), KeyError("b")
    first.__cause__, second.__cause__ = second, first
    assert type_and_place(first).split(" ")[0] in ("ValueError", "KeyError")
    group = ExceptionGroup("synthetic", [ExceptionGroup("inner", [ZeroDivisionError("x")])])
    assert type_and_place(group) == "ZeroDivisionError"


def test_log_filter_never_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    shown = io.StringIO()
    handler = logging.StreamHandler(shown)
    log = logging.getLogger("synthetic.quick")
    monkeypatch.setattr(log, "handlers", [handler])
    monkeypatch.setattr(log, "propagate", False)
    keep_error_text_out_of_the_log()
    try:
        raise RuntimeError(CANARY)
    except RuntimeError:
        log.exception("%d of %s", "wrong")
    log.error("%d", "wrong")  # logging itself reports this one
    log.error("a normal line")
    assert "RuntimeError at " in shown.getvalue() and CANARY not in shown.getvalue()
    assert shown.getvalue().endswith("a normal line\n")


# ---- 2. files of a stopped restore ------------------------------------------------

KILLED_RESTORES = '''
import os
import shutil
import signal
import sys
from pathlib import Path

from password_hub.backup import restore_backup
from password_hub.db import Database
from password_hub.hub_state import AppConfig, HubState
from password_hub.keyring import Keyring
from password_hub.vault import Vault

mode, folder, recovery_key = sys.argv[1], Path(sys.argv[2]), sys.argv[3]
replace = mode == "replace"
data = (folder / "backup").read_bytes()
left = set()


def start():
    """The next process start."""
    target = work / "vault.db"
    HubState(Vault(target), AppConfig(db_path=target)).open_at_startup()


for moment in range(1, 1000):
    work = folder / "work"
    shutil.rmtree(work, ignore_errors=True)
    shutil.copytree(folder / "old" if replace else folder / "empty", work)
    target = work / "vault.db"
    child = os.fork()
    if child == 0:
        seen = 0

        def stop_at_the_moment(event, arguments):
            global seen
            if event in ("open", "os.link", "os.rename", "os.remove", "os.chmod") and any(
                str(work) in str(argument) for argument in arguments
            ):
                seen += 1
                if seen == moment:
                    os.kill(os.getpid(), signal.SIGKILL)

        sys.addaudithook(stop_at_the_moment)
        restore_backup(data, target, recovery_key=recovery_key, allow_replace=replace)
        os._exit(0)
    _, status = os.waitpid(child, 0)
    left |= {
        "backup" if "-backup-" in path.name else path.name[17:]
        for path in work.glob(".restore-*")
    }
    start()
    if not replace and not target.exists():
        # Nothing is complete yet, so nothing is deleted. The next restore works.
        restore_backup(data, target, recovery_key=recovery_key, allow_replace=False)
        start()
    names = sorted(path.name for path in work.iterdir())
    assert names == ["vault.db", "vault.db.keyring.json"], (moment, names)
    db = Database(target, Keyring.load(target).unwrap_recovery(recovery_key))
    assert db.query_one("SELECT count(*) FROM entries")[0] == 1, moment
    db.close()
    if status == 0:
        break
assert status == 0 and moment > 20, (status, moment)
print(moment, *sorted(left))
'''


@pytest.mark.parametrize("mode", ["replace", "create"])
def test_kill_at_any_moment_of_a_restore_leaves_no_file_after_the_next_start(
    hub: Hub, tmp_path: Path, mode: str
) -> None:
    work = tmp_path / "restores"
    (work / "empty").mkdir(parents=True)
    vault = hub.vault()
    (work / "backup").write_bytes(vault.create_backup())
    vault.lock()
    (hub.db_path.parent).rename(work / "old")
    done = python("-c", KILLED_RESTORES, mode, str(work), hub.recovery_key)
    assert done.returncode == 0, done.stderr
    kinds = set(done.stdout.split()[1:])
    # The test is only worth something if these files really were left behind.
    assert {".db", ".json"} <= kinds and ("backup" in kinds) is (mode == "replace")


RUNNING_RESTORE = '''
import sys
from pathlib import Path

from password_hub.backup import commit_restore, discard_restore, prepare_restore

prepared = prepare_restore(Path(sys.argv[1]).read_bytes(), sys.argv[2], password=sys.argv[3])
print("ready", flush=True)
sys.stdin.readline()
commit_restore(prepared)
discard_restore(prepared)
'''


def start(target: Path) -> HubState:
    state = HubState(Vault(target), AppConfig(db_path=target))
    state.open_at_startup()
    return state


def leftovers(folder: Path) -> list[Path]:
    made = [
        folder / f".restore-abcd_012{end}"
        for end in (".json", ".db", ".db-journal", ".db-wal", ".db-shm")
    ]
    made.append(folder / ".restore-backup-abcd_012.bak")
    for path in made:
        path.write_text("synthetic")
    return made


def test_start_never_touches_a_restore_that_runs_in_another_process(
    hub: Hub, tmp_path: Path
) -> None:
    (tmp_path / "backup").write_bytes(hub.vault().create_backup())
    old = leftovers(hub.db_path.parent)
    process = subprocess.Popen(
        [sys.executable, "-c", RUNNING_RESTORE, tmp_path / "backup", hub.db_path, PASSWORD],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
        env={**os.environ, "PYTHONPATH": str(SOURCE)},
    )
    assert process.stdout is not None and process.stdout.readline() == "ready\n"
    before = everything_in(hub.db_path.parent)
    start(hub.db_path)
    assert everything_in(hub.db_path.parent) == before, "a file of a running restore is gone"
    process.communicate("go on\n", timeout=30)
    assert process.returncode == 0
    start(hub.db_path)
    assert not any(path.exists() for path in old)
    assert hub.vault().list_entries()


def test_restore_in_the_hub_frees_the_lock(hub: Hub) -> None:
    app = hub.start()
    data = app.state.vault.create_backup()
    for right in (False, True):
        client = browser(app)
        csrf = sign_in(client)
        password = PASSWORD if right else "wrong"
        headers = {"X-Backup-Password": password, "X-Backup-Confirm": "1", **csrf}
        answer = client.post("/api/v1/backup/restore", content=data, headers=headers)
        assert answer.status_code == (200 if right else 400)
        [old, *_] = leftovers(hub.db_path.parent)
        start(hub.db_path)
        assert not old.exists(), "the restore still holds its lock"


def test_restore_that_fails_while_it_is_prepared_frees_the_lock(
    hub: Hub, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = hub.vault().create_backup()

    def fails(*args: Any) -> None:
        raise OSError("synthetic")

    with monkeypatch.context() as patched, pytest.raises(HubError):
        patched.setattr("password_hub.backup._stage_database", fails)
        restore_backup(data, hub.db_path, password=PASSWORD)
    [old, *_] = leftovers(hub.db_path.parent)
    start(hub.db_path)
    assert not old.exists(), "the failed restore still holds its lock"


def test_restore_does_not_wait_for_ever_for_another_process(
    hub: Hub, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = hub.vault().create_backup()
    before = everything_in(hub.db_path.parent)
    other = os.open(hub.db_path.parent, os.O_RDONLY)
    fcntl.flock(other, fcntl.LOCK_EX)
    monkeypatch.setattr("password_hub.backup.FOLDER_LOCK_SECONDS", 0.1)
    with pytest.raises(BackupError, match="Another process works on the folder"):
        restore_backup(data, hub.db_path, password=PASSWORD)
    assert everything_in(hub.db_path.parent) == before
    os.close(other)
    restore_backup(data, hub.db_path, password=PASSWORD)


@pytest.mark.parametrize(
    "reason",
    ["unfinished restore", "restore of another vault", "no keys", "no database", "no lock"],
)
def test_files_stay_while_anything_may_need_them(
    hub: Hub, monkeypatch: pytest.MonkeyPatch, reason: str
) -> None:
    folder = hub.db_path.parent
    files = leftovers(folder)
    if reason == "unfinished restore":
        (folder / "vault.db.restore.json").write_text("not readable")
    elif reason == "restore of another vault":
        (folder / "other.db.restore.json").write_text("{}")
    elif reason == "no keys":
        keyring_path(hub.db_path).rename(folder / "keys away")
    elif reason == "no database":
        hub.db_path.rename(folder / "database away")
    else:

        def refused(*args: Any) -> None:
            raise OSError("synthetic: this file system has no locks")

        monkeypatch.setattr("password_hub.backup.fcntl.flock", refused)
    start(hub.db_path)
    assert all(path.exists() for path in files)


def test_only_files_of_the_hub_are_deleted(hub: Hub) -> None:
    folder = hub.db_path.parent
    files = leftovers(folder)
    others = [
        ".restore-abcd_01.db", ".restore-abcd_0123.db", ".restore-ABCD_012.db",
        ".restore-abcd_012.txt", ".restore-abcd_012.db-old", ".restore-backup-abcd_012.db",
        ".restore-abcd_012.bak", "x.restore-abcd_012.db", ".restore-abcd_012.json\n",
    ]
    for name in others:
        (folder / name).write_text("synthetic")
    (folder / ".restore-folder_0.db").mkdir()
    (folder / ".restore-link_012.db").symlink_to(hub.db_path)
    start(hub.db_path)
    assert not any(path.exists() for path in files)
    left = {path.name for path in folder.iterdir()} - {"vault.db", "vault.db.keyring.json"}
    assert left == {*others, ".restore-folder_0.db", ".restore-link_012.db"}
    assert hub.vault().list_entries()


# ---- 3. the status of a page when the vault cannot take the change ---------------


def synthetic(code: int) -> sqlcipher3.OperationalError:
    error = sqlcipher3.OperationalError(f"synthetic text {CANARY}")
    error.sqlite_errorcode = code
    return error


class Disk:
    """A connection whose changes fail, at the first write or only at the end."""

    def __init__(self, vault: Vault, code: int, when: str) -> None:
        self._db = vault._require_unlocked()
        self._real, self._error, self._when = self._db.conn, synthetic(code), when
        self._db.conn = self

    def __getattr__(self, name: str) -> Any:
        return getattr(self._real, name)

    def execute(self, sql: str, *parameters: Any) -> Any:
        if self._when == "write" and sql.lstrip().startswith(("INSERT", "UPDATE", "DELETE")):
            self._real.rollback()  # SQLite does this by itself
            raise self._error
        return self._real.execute(sql, *parameters)

    def commit(self) -> None:
        if self._when in ("commit", "once"):
            self._real.rollback()
            if self._when == "once":
                self.works_again()
            raise self._error
        self._real.commit()

    def works_again(self) -> None:
        self._db.conn = self._real


def changes(app: Any, entry_id: str, token_id: str) -> dict[str, dict[str, str]]:
    """Every form that saves something, with a body that is correct."""
    app.state.hub.import_proposals["synthetic"] = (
        [ImportProposal(name="New", entry_type="other", description="", fields={})],
        time.time(),
    )
    new = {
        "entry_type": "other", "name": "New", "modes": "owner_only",
        "custom_label": "x", "custom_value": "x",
    }
    return {
        "/tokens": {"name": "New"},
        f"/tokens/{token_id}/grants": {"scope": "rotate_secret", "action": "grant"},
        f"/tokens/{token_id}/expiry": {"expires_in_days": "30"},
        f"/tokens/{token_id}/revoke": {},
        "/entries": new,
        f"/entries/{entry_id}/edit": {
            "expected_revision": "1", "name": "New", "modes": "hub",
            "field__edit__service": "x", "field__edit__base_url": "https://api.example.test",
        },
        f"/entries/{entry_id}/retire": {"expected_revision": "1"},
        "/settings": {"server_instructions": "New", "link_lifetime_seconds": "60"},
        "/import/synthetic/confirm": {"confirm": "1", "type_0": "other", "name_0": "New"},
    }


@pytest.mark.parametrize("trouble", ["busy", "full", "locked"])
def test_change_that_the_vault_cannot_take_has_the_right_status(
    hub: Hub, monkeypatch: pytest.MonkeyPatch, trouble: str
) -> None:
    monkeypatch.setattr("password_hub.db.BUSY_SECONDS", 0)
    app = hub.start()
    vault = app.state.vault
    other = hub.vault()._require_unlocked().conn
    real = website_module._check_form_csrf
    error: HubError = {
        "busy": DatabaseBusyError(), "full": VaultDiskError(full=True), "locked": HubLockedError()
    }[trouble]
    status = {"busy": 503, "full": 507, "locked": 423}[trouble]

    def then_trouble(*args: Any) -> None:
        real(*args)  # the session is good, and the trouble begins after it
        if trouble == "busy":
            other.execute("BEGIN IMMEDIATE")
        elif trouble == "full":
            Disk(vault, sqlcipher3.SQLITE_FULL, "commit")
        else:
            vault.lock()

    token_id = vault.list_tokens()[0].id
    pages = {}
    for path, body in changes(app, hub.entry.id, token_id).items():
        client = quiet_browser(app)
        csrf = sign_in(client)["X-CSRF-Token"]
        with monkeypatch.context() as patched:
            patched.setattr(website_module, "_check_form_csrf", then_trouble)
            answer = client.post(path, data={"csrf_token": csrf, **body}, headers=HTML)
        pages[path] = (answer.status_code, error.message in answer.text)
        assert CANARY not in answer.text
        if trouble == "busy":
            other.rollback()
        elif trouble == "full":
            vault._db.conn.works_again()
    assert pages == dict.fromkeys(pages, (status, True))
    vault.unlock(PASSWORD)
    assert [entry.name for entry in vault.list_entries()] == [hub.entry.name]
    assert len(vault.list_tokens()) == 1


def test_page_and_preview_that_cannot_read_do_not_blame_the_request(
    hub: Hub, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = hub.start()
    client = quiet_browser(app)
    csrf = sign_in(client)

    def busy(*args: Any, **kwargs: Any) -> Any:
        raise DatabaseBusyError

    monkeypatch.setattr(Vault, "get_entry", busy)
    monkeypatch.setattr(website_module, "_preview_payload", busy)
    for page in ("", "/edit", "/duplicate"):
        assert client.get(f"/entries/{hub.entry.id}{page}").status_code == 503
    for route in ("/entries/preview-access", "/tokens/preview-access"):
        answer = client.post(route, headers=csrf, json={})
        assert (answer.status_code, answer.json()["error"]["code"]) == (503, "DB_BUSY")


# ---- 4. the name of a new backup ---------------------------------------------------


def test_newest_name_always_has_the_newest_password(night: Night) -> None:
    for _ in range(2):
        night.job.back_up_now()  # the second one deletes the first, so that name is free
    night.vault.change_password(PASSWORD, NEW_PASSWORD)
    for _ in range(12):
        night.job.back_up_now()
        assert opens(night.newest(), NEW_PASSWORD), night.files()
    night.vault.change_password(NEW_PASSWORD, PASSWORD)
    night.now -= timedelta(seconds=30)  # the clock was corrected
    night.job.back_up_now()
    assert opens(night.newest(), PASSWORD), night.files()


def test_wrong_clock_never_moves_new_names_ahead(night: Night) -> None:
    night.now = START + timedelta(days=400)
    night.look()
    [ahead] = night.files()
    night.now = START
    night.job.back_up_now()
    hub_id = night.marker().name.split("-")[2]
    assert night.files() == [file_name(hub_id, START), ahead]
    night.job.back_up_now()
    assert night.files() == [file_name(hub_id, START + timedelta(seconds=1)), ahead]


def test_rule_for_a_new_name() -> None:
    now = START.replace(microsecond=500_000)

    def after(*seconds: float, hub_id: str = HUB_ID) -> float:
        names = [file_name(hub_id, START + timedelta(seconds=item)) for item in seconds]
        made = time_for_new_name([*names, "other file"], HUB_ID, now)
        assert files_to_delete(names, HUB_ID, names[-1]) == sorted(
            set(names) - {max(names), names[-1]}
        ) or hub_id != HUB_ID
        return (made.replace(microsecond=0) - START).total_seconds()

    assert after(-1) == after(-90) == after(3600) == after(5, hub_id="f" * 16) == 0
    assert after(0) == after(0, 61) == 1 and after(0, 4) == 5


# ---- 5. a disk that is full or fails ------------------------------------------------

PAGES = (
    "/entries", "/entries/new", "/tokens", "/activity", "/settings", "/import",
    "/retirement-requests",
)
WARNING = 'id="disk-warning"'


@pytest.mark.parametrize("when", ["write", "commit"])
@pytest.mark.parametrize(
    ("number", "code", "status"),
    [
        (sqlcipher3.SQLITE_FULL, "DISK_FULL", 507),
        (sqlcipher3.SQLITE_IOERR | 3 << 8, "DISK_ERROR", 500),  # SQLITE_IOERR_WRITE
        (sqlcipher3.SQLITE_CANTOPEN, "DISK_ERROR", 500),
        (sqlcipher3.SQLITE_READONLY, "DISK_ERROR", 500),
    ],
)
def test_owner_can_read_and_lock_when_the_disk_fails(
    hub: Hub, when: str, number: int, code: str, status: int
) -> None:
    app = hub.start()
    vault, sessions = app.state.vault, app.state.hub.sessions
    client = quiet_browser(app)
    csrf = sign_in(client)
    assert WARNING not in client.get("/settings").text
    message = VaultDiskError(full=code == "DISK_FULL").message
    disk = Disk(vault, number, when)
    clock = datetime.now(UTC)
    sessions._clock = lambda: clock
    for page in (*PAGES, f"/entries/{hub.entry.id}", f"/entries/{hub.entry.id}/edit"):
        clock += timedelta(minutes=20)  # the session lives on, like on a good disk
        shown = client.get(page)
        assert shown.status_code == 200 and WARNING in shown.text, page
    for route in ("/entries", "/settings", "/tokens", "/auth/status"):
        assert client.get(f"/api/v1{route}").status_code == 200

    assert client.get("/help").status_code == 200

    def code_of(answer: Any) -> Any:
        assert answer.status_code == status and CANARY not in answer.text, answer.text
        return answer.json()["error"]["code"]

    assert code_of(client.post("/api/v1/tokens", headers=csrf, json={"name": "New"})) == code
    late = quiet_browser(app)
    body = {"password": PASSWORD}
    assert code_of(late.post("/api/v1/auth/unlock", json=body)) == code
    refused = late.post("/sign-in", data=body)
    assert refused.status_code == status and message in refused.text
    assert WARNING not in refused.text
    assert late.post("/sign-in", data={"password": "wrong"}).status_code == 401
    assert f"{code}: {message}" in agent_tool_call(app, hub.agent_token)

    again = quiet_browser(app)
    disk.works_again()
    signed_in = sign_in(again)
    Disk(vault, number, when)
    assert again.post("/api/v1/auth/logout", headers=signed_in).status_code == 200
    assert again.get("/api/v1/entries").status_code == 401, "signed out, but still valid"
    vault._db.conn.works_again()
    client.get("/entries")
    assert WARNING not in client.get("/settings").text
    Disk(vault, number, when)
    clock += timedelta(minutes=31)
    assert client.get("/entries").headers["location"] == "/sign-in", "the session never ends"
    vault._db.conn.works_again()

    csrf = sign_in(client)
    Disk(vault, number, when)
    assert client.post("/lock", data={"csrf_token": csrf["X-CSRF-Token"]}).status_code == 303
    assert vault.locked
    assert len(hub.vault().list_tokens()) == 1


@pytest.mark.parametrize("what", ["password", "setup", "restore", "deposit"])
def test_action_on_a_full_disk_says_so_and_changes_nothing(
    hub: Hub, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, what: str
) -> None:
    app = hub.start()
    vault = app.state.vault
    data = vault.create_backup()
    client = quiet_browser(app)
    csrf = sign_in(client)

    def no_space(*args: Any, **kwargs: Any) -> Any:
        raise OSError(28, f"synthetic {CANARY}")

    if what == "password":
        monkeypatch.setattr("password_hub.keyring._atomic_write", no_space)
        body = {"old_password": PASSWORD, "new_password": NEW_PASSWORD}
        answer = client.post("/api/v1/auth/change-password", headers=csrf, json=body)
        assert (answer.status_code, answer.json()["error"]["code"]) == (500, "KEYS_NOT_SAVED")
        assert "Nothing was changed" in answer.text
        vault.verify_password(PASSWORD)
    elif what == "setup":
        target = tmp_path / "new" / "vault.db"
        with monkeypatch.context() as patched, pytest.raises(VaultDiskError) as caught:
            patched.setattr("password_hub.keyring._atomic_write", no_space)
            Vault.create(target, PASSWORD)
        assert caught.value.code == "DISK_FULL" and not list(target.parent.iterdir())
        Vault.create(target, PASSWORD)[0].lock()
    elif what == "restore":
        before = everything_in(hub.db_path.parent)
        for step, error in (
            ("run_migrations", synthetic(sqlcipher3.SQLITE_FULL)), ("_write_temp_json", None),
            ("_snapshot_file", None),
        ):

            def fails(*args: Any, error: Any = error, **kwargs: Any) -> Any:
                raise error or OSError(28, "synthetic")

            with monkeypatch.context() as patched, pytest.raises(HubError) as refused:
                patched.setattr(f"password_hub.backup.{step}", fails)
                restore_backup(data, hub.db_path, password=PASSWORD)
            assert refused.value.code == "BACKUP_FAILED"
            assert "data was left untouched. The disk with the vault data is full" in (
                refused.value.message
            )
            assert everything_in(hub.db_path.parent) == before
    else:
        token, _ = vault.create_token(
            "synthetic writer", entry_scope="all_active", grants=["rotate_secret"]
        )
        issued = app.state.hub.maintenance.issue_deposit(
            token=token, action="rotate_secret", source_ip="127.0.0.1",
            entry_ref=hub.entry.id, expected_revision=1, target_field="token",
        )
        Disk(vault, sqlcipher3.SQLITE_FULL, "once")
        answer = client.post(issued.path, json={"value": "synthetic rotated"})
        assert (answer.status_code, answer.json()["error"]["code"]) == (507, "DISK_FULL")
        assert client.post(issued.path, json={"value": "synthetic rotated"}).status_code == 200


@pytest.mark.parametrize("retired", [False, True])
def test_import_on_a_full_disk_names_the_disk(hub: Hub, retired: bool) -> None:
    app = hub.start()
    client = quiet_browser(app)
    csrf = sign_in(client)
    proposal = ImportProposal(
        name="New", entry_type="other", description="", fields={}, retired=retired
    )
    app.state.hub.import_proposals["synthetic"] = ([proposal], time.time())
    Disk(app.state.vault, sqlcipher3.SQLITE_FULL, "write")
    answer = client.post("/api/v1/import/synthetic/confirm", headers=csrf, json={"confirm": True})
    assert (answer.status_code, answer.json()["error"]["code"]) == (507, "DISK_FULL")


def test_full_disk_does_not_refuse_the_token_of_an_agent(
    hub: Hub, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = hub.start()

    def full(*args: Any, **kwargs: Any) -> None:
        raise VaultDiskError(full=True)

    monkeypatch.setattr(Vault, "verify_token", full)
    assert "DISK_FULL: " in agent_tool_call(app, hub.agent_token)


def test_no_space_for_this_user_is_a_full_disk() -> None:
    for number in (errno.ENOSPC, errno.EDQUOT):
        found = disk_error(OSError(number, "synthetic"))
        assert found is not None and found.code == "DISK_FULL"
    assert disk_error(OSError(errno.EPERM, "synthetic")) is None


def test_saving_settings_keeps_the_visibility_of_owner_only_entries(hub: Hub) -> None:
    settings = SettingsService(hub.vault())
    settings.update(show_owner_only_metadata=True)
    assert settings.update(link_lifetime_seconds=99).show_owner_only_metadata is True


def test_backup_now_says_if_the_file_is_there(night: Night) -> None:
    app = night.app
    client = quiet_browser(app)
    csrf = {"csrf_token": sign_in(client)["X-CSRF-Token"]}
    write = job_module._write

    def full_after_the_file(target: Path, *args: Any) -> bool:
        result = write(target, *args)
        if target.suffix == ".gphbackup":
            Disk(app.state.vault, sqlcipher3.SQLITE_FULL, "commit")
        return result

    with pytest.MonkeyPatch.context() as patched:
        patched.setattr(job_module, "_write", full_after_the_file)
        page = client.post("/settings/backup-now", data=csrf)
    assert page.status_code == 507 and len(night.files()) == 1
    assert "The new backup file is complete" in page.text and "No new backup" not in page.text
    page = client.post("/settings/backup-now", data=csrf)
    assert page.status_code == 507 and "No new backup" in page.text
    assert len(night.files()) == 1


REALLY_FULL = '''
import os
import sys
from pathlib import Path

import test_automatic_open as automatic
from test_automatic_open import PASSWORD, Hub
from test_recovery_and_restart_gaps import agent_tool_call, quiet_browser

folder = Path(sys.argv[1])
hub = Hub(folder)
os.environ.update(
    GPH_DB_PATH=str(hub.db_path), GPH_KEY_FILE_PATH=str(hub.key_file), GPH_SECURE_COOKIES="0"
)
app = hub.start()
client = quiet_browser(app)
csrf = automatic.sign_in(client)
before = hub.db_path.read_bytes()
try:
    with open(folder / "filler", "wb", buffering=0) as filler:
        while True:
            filler.write(bytes(4096))
except OSError as exc:
    assert exc.errno == 28
for page in ("/entries", "/tokens", "/activity", "/settings", f"/entries/{hub.entry.id}"):
    answer = client.get(page)
    assert answer.status_code == 200 and "data is full" in answer.text, (page, answer.text)
form = {"csrf_token": csrf["X-CSRF-Token"]}
answer = client.post("/tokens", data={**form, "name": "New"})
assert answer.status_code == 507 and "could not finish this" in answer.text, answer.text
assert "DISK_FULL" in agent_tool_call(app, hub.agent_token)
assert client.post("/lock", data=form).status_code == 303 and app.state.vault.locked
answer = quiet_browser(app).post("/sign-in", data={"password": PASSWORD})
assert answer.status_code == 507 and "data is full" in answer.text, answer.text
assert hub.start().state.vault.locked
assert hub.db_path.read_bytes() == before
(folder / "filler").unlink()
app = hub.start()
assert not app.state.vault.locked and len(app.state.vault.list_tokens()) == 1
check = app.state.vault._db.conn.execute("PRAGMA integrity_check").fetchall()
assert [tuple(row) for row in check] == [("ok",)]
print("good")
'''


def test_file_system_that_is_really_full(tmp_path: Path) -> None:
    """In a namespace of its own, where a user may mount a small file system."""
    mount = ["unshare", "--user", "--map-root-user", "--mount", "sh", "-c"]
    folder = tmp_path / "small"
    folder.mkdir()
    script = 'mount -t tmpfs -o size=1m none "$0" && exec "$@"'
    try:
        possible = subprocess.run([*mount, script, folder, "true"], check=False).returncode == 0
    except FileNotFoundError:
        possible = False
    if not possible:
        pytest.skip("this system lets no user mount a file system")
    done = subprocess.run(
        [*mount, script, folder, sys.executable, "-W", "ignore", "-c", REALLY_FULL, folder],
        capture_output=True, text=True, check=False, timeout=60,
        env={**os.environ, "PYTHONPATH": f"{SOURCE}:{Path(__file__).parent}"},
    )
    assert done.returncode == 0 and done.stdout == "good\n", done.stderr


# ---- 6. Settings and a key-file folder that does not answer ------------------------


def test_settings_do_not_wait_for_the_folder_of_the_key_file(
    hub: Hub, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "link").symlink_to(hub.key_file.parent)
    app = hub.start()
    client = browser(app)
    sign_in(client)

    def used() -> Any:
        return client.get("/api/v1/settings").json()["settings"]["key_file"]["used_at_restart"]

    app.state.config.key_file_path = tmp_path / "link" / hub.key_file.name
    assert used() is True, "the same folder behind a link"
    go_on = threading.Event()
    resolve = os.path.realpath

    def hangs(path: Any, **kwargs: Any) -> Any:
        if Path(path) == tmp_path / "link":
            assert go_on.wait(20)
        return resolve(path, **kwargs)

    monkeypatch.setattr(os.path, "realpath", hangs)
    try:
        for _ in range(4):
            began = time.monotonic()
            assert client.get("/settings").status_code == 200
            assert time.monotonic() - began < 2
        time.sleep(0.6)
        waiting = [item for item in threading.enumerate() if item.name == "key-file-path"]
        assert len(waiting) == 1
    finally:
        go_on.set()
    waiting[0].join()
    assert used() is True


# ---- 7. the answer to a refused token ------------------------------------------------


def test_refused_token_gets_the_reason_and_no_call_for_a_login(hub: Hub) -> None:
    vault = hub.vault()
    tokens = {}
    for name in ("ended", "revoked"):
        token, tokens[name] = vault.create_token(name, expires_in_days=30)
        if name == "revoked":
            vault.revoke_token(token.id)
    vault._require_unlocked().execute(
        "UPDATE agent_tokens SET expires_at = '2020-01-01T00:00:00+00:00' WHERE name = 'ended'"
    )
    client = quiet_browser(hub.start())
    tokens["unknown"] = "synthetic unknown"
    for name, raw in tokens.items():
        answer = client.post("/mcp", headers={"authorization": f"Bearer {raw}"}, json={})
        assert answer.status_code == 401 and "www-authenticate" not in answer.headers
        error = answer.json()["error"]
        assert error.keys() == {"code", "message"} and error["code"] == "TOKEN_INVALID"
        assert ("has ended" in error["message"]) is (name == "ended")
        assert (error["message"] == "Invalid token") is (name == "unknown"), error
    answer = client.post("/mcp", json={})
    assert answer.status_code == 401 and answer.headers["www-authenticate"] == "Bearer"
