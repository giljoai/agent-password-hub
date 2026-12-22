"""Independent security verification for hub-side API and SSH operations.

Synthetic canary data only. Exercises the public engines and the MCP server over
real in-process Streamable HTTP.
"""

from __future__ import annotations

import asyncio
import base64
import json
import re
import socket
import subprocess
import threading
import warnings
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import asyncssh
import httpx
import httpx2
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from password_hub import SettingsService, Vault
from password_hub.api_call import ApiCallEngine
from password_hub.app import create_full_app
from password_hub.errors import (
    BadKeyFormatError,
    HeaderOverrideRefusedError,
    HostKeyChangedError,
    HostMismatchError,
    HubError,
    OperationTimeoutError,
    PassphraseProtectedKeyError,
    RedirectRefusedError,
    SudoNotAllowedError,
    ValidationError,
    WritesNotAllowedError,
)
from password_hub.hub_state import AppConfig
from password_hub.ssh_ops import SshEngine, sudo_with_password

warnings.filterwarnings("ignore", category=DeprecationWarning)

PASSWORD = "correct horse battery staple"
API_CANARY = "SYNTH_SEC_API_CANARY_7a6b5c4d3e2f"
SUDO_CANARY = "SYNTH_SEC_SUDO_CANARY_1f2e3d4c5b6a"
BODY_MARKER = "SYNTH_REQUEST_BODY_MARKER_998877"
CMD_MARKER = "SYNTH_CMD_MARKER_112233"
CSRF = "X-CSRF-Token"
AUTH_IP = "127.0.0.1"
LINK_IN_COMMAND = re.compile(r"https?://[^\s\"]+/t/[A-Za-z0-9_-]+")


def run(coro: Any) -> Any:
    return asyncio.run(coro)


# ---------------------------------------------------------------------------
# Fixtures: local synthetic HTTP server with request recording
# ---------------------------------------------------------------------------


class _Recorder:
    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []


@contextmanager
def local_http(recorder: _Recorder, *, redirect_to: str | None = None) -> Iterator[str]:
    class Handler(BaseHTTPRequestHandler):
        def _handle(self) -> None:
            length = int(self.headers.get("Content-Length", "0") or 0)
            raw_body = self.rfile.read(length) if length else b""
            recorder.requests.append(
                {
                    "method": self.command,
                    "path": self.path,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "body": raw_body.decode("utf-8", errors="replace"),
                }
            )
            if self.path.startswith("/redirect"):
                self.send_response(302)
                self.send_header("Location", redirect_to or "https://elsewhere.invalid/x")
                self.end_headers()
                return
            if self.path.startswith("/big"):
                payload = b"B" * (1024 * 1024 + 64)
            elif self.path.startswith("/echo"):
                payload = (
                    f"body-echo::{raw_body.decode('utf-8', errors='replace')}::"
                    f"{API_CANARY}::auth={self.headers.get('Authorization', '')}"
                ).encode()
            else:
                payload = f"ok::{API_CANARY}".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("X-Echo", f"token={API_CANARY}")
            self.send_header("Set-Cookie", "sid=synthetic")
            self.end_headers()
            self.wfile.write(payload)

        do_GET = _handle
        do_HEAD = _handle
        do_POST = _handle
        do_PUT = _handle
        do_PATCH = _handle
        do_DELETE = _handle

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def api_entry(
    vault: Vault,
    base_url: str,
    *,
    name: str = "Sec API",
    allowed_modes: set[str] | None = None,
) -> Any:
    return vault.create_entry(
        name=name,
        entry_type="api_key_or_token",
        fields=[
            {"label": "service", "kind": "plain", "value": "synthetic svc"},
            {"label": "base_url", "kind": "plain", "value": base_url},
            {"label": "token", "kind": "secret", "value": API_CANARY, "description": "token"},
        ],
        allowed_modes=allowed_modes,
    )


def set_plain(vault: Vault, entry_id: str, label: str, value: str) -> Any:
    entry = vault.get_entry(entry_id)
    return vault.update_entry(
        entry.id,
        expected_revision=entry.revision,
        fields=[{"label": label, "kind": "plain", "value": value}],
    )


# ---------------------------------------------------------------------------
# Group A: call_api invariants
# ---------------------------------------------------------------------------


def test_call_api_each_attachment_mode_reaches_only_stored_base_url(tmp_path: Path) -> None:
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    recorder = _Recorder()
    with local_http(recorder) as base_url:
        cases = [
            ("bearer", {}, {"authorization": f"Bearer {API_CANARY}"}),
            (
                "basic",
                {"username": "svc-user"},
                {
                    "authorization": "Basic "
                    + base64.b64encode(f"svc-user:{API_CANARY}".encode()).decode()
                },
            ),
            (
                "header",
                {"header_name": "X-Api-Key", "header_prefix": "Token "},
                {"x-api-key": f"Token {API_CANARY}"},
            ),
            ("query", {"query_param_name": "api_key"}, {}),
        ]
        engine = ApiCallEngine(vault)
        for idx, (mode, fields, expected) in enumerate(cases):
            entry = api_entry(vault, base_url, name=f"Mode {idx}")
            for label, value in fields.items():
                set_plain(vault, entry.id, label, value)
            set_plain(vault, entry.id, "attach_mode", mode)
            before = len(recorder.requests)
            result = run(
                engine.call_api(
                    entry.id,
                    field="token",
                    path="/echo",
                    query={"q": "1"},
                )
            )
            assert result["status"] == 200
            seen = recorder.requests[before]
            split = urlsplit(base_url)
            assert seen["headers"]["host"] == split.netloc
            path_q = urlsplit(seen["path"])
            assert path_q.path == "/echo"
            for key, value in expected.items():
                assert seen["headers"][key] == value
            if mode == "query":
                assert parse_qs(path_q.query)["api_key"] == [API_CANARY]
            else:
                assert "api_key" not in parse_qs(path_q.query)
            assert API_CANARY not in result["body"]
            assert API_CANARY not in json.dumps(result["headers"])
            assert "set-cookie" not in {k.lower() for k in result["headers"]}
    vault.lock()


def test_call_api_other_host_and_cross_host_redirect_refused(tmp_path: Path) -> None:
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    recorder = _Recorder()
    stolen = _Recorder()
    with (
        local_http(stolen) as other_url,
        local_http(recorder, redirect_to=f"{other_url}/stolen") as base_url,
    ):
        entry = api_entry(vault, base_url)
        engine = ApiCallEngine(vault)
        for bad_path in (
            "https://evil.invalid/steal",
            f"{other_url}/steal",
            "//evil.invalid/steal",
            "/\\evil.invalid/steal",
        ):
            with pytest.raises(HostMismatchError):
                run(engine.call_api(entry.id, field="token", path=bad_path))
        assert recorder.requests == []
        with pytest.raises(RedirectRefusedError):
            run(engine.call_api(entry.id, field="token", path="/redirect"))
        assert len(recorder.requests) == 1
        assert stolen.requests == []
        assert len(stolen.requests) == 0
        assert API_CANARY not in str(stolen.requests)
    vault.lock()


def test_call_api_write_gate_and_override_refusals(tmp_path: Path) -> None:
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    recorder = _Recorder()
    with local_http(recorder) as base_url:
        entry = api_entry(vault, base_url)
        engine = ApiCallEngine(vault)
        for method in ("GET", "HEAD"):
            res = run(engine.call_api(entry.id, field="token", method=method, path="/"))
            assert res["status"] == 200
        count_before = len(recorder.requests)
        for method in ("POST", "PUT", "PATCH", "DELETE"):
            with pytest.raises(WritesNotAllowedError):
                run(
                    engine.call_api(
                        entry.id, field="token", method=method, path="/echo", body=BODY_MARKER
                    )
                )
        assert len(recorder.requests) == count_before
        assert all(r["body"] == "" for r in recorder.requests)

        for headers in (
            {"Authorization": "Bearer attacker"},
            {"authorization": "Bearer attacker"},
            {"HOST": "evil.invalid"},
            {" Host ": "evil.invalid"},
        ):
            with pytest.raises(HeaderOverrideRefusedError):
                run(engine.call_api(entry.id, field="token", path="/", headers=headers))
        with pytest.raises(ValidationError):
            run(engine.call_api(entry.id, field="token", path="/echo?api_key=evil"))

        set_plain(vault, entry.id, "allow_writes", "true")
        wrote = run(
            engine.call_api(entry.id, field="token", method="POST", path="/echo", body=BODY_MARKER)
        )
        assert wrote["status"] == 200
        assert recorder.requests[-1]["method"] == "POST"
        assert recorder.requests[-1]["body"] == BODY_MARKER

        set_plain(vault, entry.id, "attach_mode", "query")
        with pytest.raises(HeaderOverrideRefusedError):
            run(
                engine.call_api(
                    entry.id, field="token", path="/echo", query={"API_KEY": "override"}
                )
            )
    vault.lock()


def test_call_api_redaction_truncation_timeout_and_no_leak_in_activity(tmp_path: Path) -> None:
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    recorder = _Recorder()
    with local_http(recorder) as base_url:
        entry = api_entry(vault, base_url)
        engine = ApiCallEngine(vault)
        SettingsService(vault).update(limits={"call_api_body_limit_bytes": 64})

        redacted = run(
            engine.call_api(
                entry.id, field="token", method="GET", path="/echo", body=None,
                source_address="10.9.8.7", token=None,
            )
        )
        assert API_CANARY not in redacted["body"]
        assert "[redacted]" in redacted["body"]
        assert API_CANARY not in json.dumps(redacted["headers"])
        lower_headers = {k.lower(): v for k, v in redacted["headers"].items()}
        assert lower_headers.get("x-echo") == "token=[redacted]"

        SettingsService(vault).update(limits={"call_api_body_limit_bytes": 32})
        big = run(engine.call_api(entry.id, field="token", path="/big"))
        assert big["truncated"] is True
        assert big["body"].endswith("\n[response truncated]")
        assert big["body"].startswith("B" * 32)
        with pytest.raises(WritesNotAllowedError) as denied:
            run(
                engine.call_api(
                    entry.id, field="token", method="POST", path="/echo", body=BODY_MARKER
                )
            )
        assert API_CANARY not in str(denied.value)
        assert BODY_MARKER not in str(denied.value)

        def timeout_handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ReadTimeout("synthetic timeout", request=request)

        async def scenario() -> None:
            async with httpx.AsyncClient(
                transport=httpx.MockTransport(timeout_handler), follow_redirects=False
            ) as client:
                with pytest.raises(OperationTimeoutError) as exc:
                    await engine.call_api(
                        entry.id, field="token", path="/", client=client
                    )
                assert API_CANARY not in str(exc.value)

        run(scenario())
        events = vault.list_activity()
        serialized = json.dumps([ev.__dict__ for ev in events], default=str)
        assert API_CANARY not in serialized
        assert BODY_MARKER not in serialized
        assert "[redacted]" not in serialized
    vault.lock()


def test_call_api_default_limits_are_one_mb_and_30s(tmp_path: Path) -> None:
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    limits = SettingsService(vault).get_limits()
    assert limits["call_api_body_limit_bytes"] == 1_048_576
    assert limits["call_api_timeout_seconds"] == 30
    assert limits["ssh_run_output_limit_bytes"] == 1_048_576
    assert limits["ssh_run_timeout_seconds"] == 60
    vault.lock()


@pytest.mark.parametrize("limit", [32, 1_048_576])
def test_api_secret_crossing_output_boundary_is_not_partially_returned(
    tmp_path: Path, limit: int,
) -> None:
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    entry = api_entry(vault, "https://fixture.invalid")
    SettingsService(vault).update(limits={"call_api_body_limit_bytes": limit})
    prefix = b"." * (limit - len(API_CANARY) + 1)

    class SplitBody(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            payload = prefix + API_CANARY.encode() + b" trailing"
            yield payload[:limit]
            yield payload[limit:]

    async def scenario() -> None:
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(
                lambda request: httpx.Response(200, stream=SplitBody())
            )
        ) as client:
            result = await ApiCallEngine(vault).call_api(entry.id, client=client)
        assert result["truncated"] is True
        visible = result["body"].removesuffix("\n[response truncated]")
        assert visible.removeprefix(prefix.decode()) in ("", "[redacted]")
        assert API_CANARY[:-1] not in result["body"]

    try:
        run(scenario())
    finally:
        vault.lock()


# ---------------------------------------------------------------------------
# Group B: ssh_run invariants
# ---------------------------------------------------------------------------


class _KeyOnlyServer(asyncssh.SSHServer):
    def __init__(self, authorized: asyncssh.SSHKey, auth_log: list[str]):
        self.authorized = authorized
        self.auth_log = auth_log

    def begin_auth(self, username: str) -> bool:
        return True

    def public_key_auth_supported(self) -> bool:
        return True

    def validate_public_key(self, username: str, key: asyncssh.SSHKey) -> bool:
        self.auth_log.append("publickey")
        return key == self.authorized

    def password_auth_supported(self) -> bool:
        self.auth_log.append("password_offered")
        return False

    def validate_password(self, username: str, password: str) -> bool:
        self.auth_log.append("password_used")
        return False


async def start_ssh(
    authorized: asyncssh.SSHKey,
    host_key: asyncssh.SSHKey,
    calls: list[tuple[str, bytes]],
    auth_log: list[str],
    *,
    respond: Any = None,
    sleep: float = 0.0,
) -> asyncssh.SSHAcceptor:
    async def handle(process: Any) -> None:
        cmd_raw = process.command
        cmd = cmd_raw.decode() if isinstance(cmd_raw, bytes) else str(cmd_raw)
        data = b""
        if process.stdin is not None and "sudo -S" in cmd:
            try:
                raw = await process.stdin.read()
                data = raw.encode() if isinstance(raw, str) else bytes(raw)
            except Exception:
                data = b""
        calls.append((cmd, data))
        if sleep:
            await asyncio.sleep(sleep)
        out = (
            respond(cmd)
            if respond is not None
            else (
                f"{SUDO_CANARY}|cmd={CMD_MARKER}|{cmd}|stdin={data.decode(errors='replace')}\n"
            ).encode()
        )
        process.stdout.write(out.decode("utf-8", errors="replace"))
        process.stderr.write("STDERR:" + SUDO_CANARY)
        process.exit(0)

    def process_factory(process: Any) -> Any:
        asyncio.ensure_future(handle(process))
        return process

    return await asyncssh.create_server(
        lambda: _KeyOnlyServer(authorized, auth_log),
        "127.0.0.1",
        0,
        server_host_keys=[host_key],
        process_factory=process_factory,
    )


class _PasswordAllowedServer(asyncssh.SSHServer):
    def __init__(self, auth_log: list[str]):
        self.auth_log = auth_log

    def begin_auth(self, username: str) -> bool:
        return True

    def public_key_auth_supported(self) -> bool:
        return True

    def validate_public_key(self, username: str, key: asyncssh.SSHKey) -> bool:
        self.auth_log.append("publickey_attempt")
        return False

    def password_auth_supported(self) -> bool:
        return True

    def validate_password(self, username: str, password: str) -> bool:
        self.auth_log.append("password_used")
        return True


def ssh_entry(vault: Vault, *, name: str = "Sec SSH") -> Any:
    return vault.create_entry(
        name=name,
        entry_type="ssh_access",
        fields=[
            {"label": "host", "kind": "plain", "value": "127.0.0.1"},
            {"label": "port", "kind": "plain", "value": "1"},
            {"label": "username", "kind": "plain", "value": "tester"},
            {"label": "private_key", "kind": "secret", "value": "placeholder"},
            {"label": "sudo_password", "kind": "secret", "value": SUDO_CANARY},
        ],
    )


def test_ssh_key_generation_import_and_passphrase_rejection(tmp_path: Path) -> None:
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    entry = ssh_entry(vault)
    engine = SshEngine(vault)
    generated = run(engine.generate_key(entry.id))
    assert generated["algorithm"] == "ssh-ed25519"
    assert generated["public_key"].startswith("ssh-ed25519 ")
    assert "PRIVATE KEY" not in json.dumps(generated)
    assert API_CANARY not in json.dumps(generated)
    stored = vault.get_entry(entry.id, reveal_secrets=True)
    priv = next(f.value for f in stored.fields if f.label == "private_key")
    assert isinstance(priv, str) and "BEGIN OPENSSH PRIVATE KEY" in priv
    assert "PRIVATE KEY" not in generated["copyable_instruction"]
    assert "authorized keys" in generated["copyable_instruction"]
    assert "tester" in generated["copyable_instruction"]
    assert "127.0.0.1" in generated["copyable_instruction"]

    imported = run(engine.import_key(entry.id, priv))
    assert imported["public_key"] == generated["public_key"]
    assert imported["fingerprint"] == generated["fingerprint"]

    key = ed25519.Ed25519PrivateKey.generate()
    encrypted = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(b"hunter2"),
    ).decode()
    with pytest.raises(PassphraseProtectedKeyError) as exc:
        run(engine.import_key(entry.id, encrypted))
    assert "passphrase" in str(exc.value).lower()
    assert "hunter2" not in str(exc.value)

    with pytest.raises(BadKeyFormatError):
        run(engine.import_key(entry.id, "definitely not a key"))
    events = vault.list_activity()
    assert all(API_CANARY not in json.dumps(e.__dict__, default=str) for e in events)
    vault.lock()


def test_ssh_key_only_auth_no_password_fallback(tmp_path: Path) -> None:
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    entry = ssh_entry(vault)
    engine = SshEngine(vault)
    generated = run(engine.generate_key(entry.id))
    authorized = asyncssh.import_public_key(generated["public_key"])
    auth_log: list[str] = []

    async def scenario() -> None:
        host_key = asyncssh.generate_private_key("ssh-ed25519")
        server = await asyncssh.create_server(
            lambda: _PasswordAllowedServer(auth_log),
            "127.0.0.1",
            0,
            server_host_keys=[host_key],
        )
        port = server.sockets[0].getsockname()[1]
        try:
            set_plain(vault, entry.id, "port", str(port))
            with pytest.raises(HubError):
                await engine.test_connection(entry.id)
        finally:
            server.close()
            await server.wait_closed()

    run(scenario())
    assert "password_used" not in auth_log
    _ = authorized
    vault.lock()


def test_ssh_host_key_pin_change_and_owner_acceptance(tmp_path: Path) -> None:
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    entry = ssh_entry(vault)
    engine = SshEngine(vault)
    generated = run(engine.generate_key(entry.id))
    authorized = asyncssh.import_public_key(generated["public_key"])
    calls: list[tuple[str, bytes]] = []
    auth_log: list[str] = []

    async def scenario() -> None:
        hk1 = asyncssh.generate_private_key("ssh-ed25519")
        s1 = await start_ssh(authorized, hk1, calls, auth_log)
        p1 = s1.sockets[0].getsockname()[1]
        set_plain(vault, entry.id, "port", str(p1))
        first = await engine.test_connection(entry.id)
        assert first["ok"] is True
        assert first["host_key_fingerprint"] == hk1.get_fingerprint()
        status = await engine.host_key_status(entry.id)
        assert status["pinned"] is True and status["pending"] is False
        assert any(cmd.strip() == "true" for cmd, _ in calls)
        s1.close()
        await s1.wait_closed()

        hk2 = asyncssh.generate_private_key("ssh-ed25519")
        s2 = await start_ssh(authorized, hk2, calls, auth_log)
        p2 = s2.sockets[0].getsockname()[1]
        try:
            set_plain(vault, entry.id, "port", str(p2))
            with pytest.raises(HostKeyChangedError):
                await engine.test_connection(entry.id)
            with pytest.raises(HostKeyChangedError):
                await engine.ssh_run(entry.id, "echo hi")
            status2 = await engine.host_key_status(entry.id)
            assert status2["pending"] is True
            assert status2["pending_fingerprint"] == hk2.get_fingerprint()
            accepted = await engine.accept_new_host_key(entry.id)
            assert accepted["fingerprint"] == hk2.get_fingerprint()
            again = await engine.test_connection(entry.id)
            assert again["ok"] is True
            assert again["host_key_fingerprint"] == hk2.get_fingerprint()
            run_after = await engine.ssh_run(entry.id, "echo hi")
            assert run_after["exit_code"] == 0
        finally:
            s2.close()
            await s2.wait_closed()

    run(scenario())
    assert "password_used" not in auth_log
    events = vault.list_activity()
    assert "host_key_accepted" in [e.action for e in events]
    vault.lock()


def test_ssh_sudo_gate_stdin_redaction_limits_and_activity(tmp_path: Path) -> None:
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    entry = ssh_entry(vault)
    engine = SshEngine(vault)
    generated = run(engine.generate_key(entry.id))
    authorized = asyncssh.import_public_key(generated["public_key"])
    calls: list[tuple[str, bytes]] = []
    auth_log: list[str] = []

    async def scenario() -> None:
        hk = asyncssh.generate_private_key("ssh-ed25519")
        server = await start_ssh(authorized, hk, calls, auth_log)
        port = server.sockets[0].getsockname()[1]
        try:
            set_plain(vault, entry.id, "port", str(port))
            with pytest.raises(SudoNotAllowedError):
                await engine.ssh_run(entry.id, f"echo {CMD_MARKER}", sudo=True)
            assert calls == []

            await engine.test_connection(entry.id)
            normal = await engine.ssh_run(entry.id, f"echo {CMD_MARKER}")
            assert normal["exit_code"] == 0
            assert SUDO_CANARY not in normal["stdout"]
            assert SUDO_CANARY not in normal["stderr"]
            assert "[redacted]" in normal["stdout"]
            assert "[redacted]" in normal["stderr"]

            set_plain(vault, entry.id, "allow_sudo", "true")
            sudo_res = await engine.ssh_run(entry.id, "id", sudo=True)
            assert sudo_res["exit_code"] == 0
            cmd, stdin = calls[-1]
            assert cmd.startswith("sudo -S -p '' -- sh -c ")
            assert SUDO_CANARY not in cmd
            assert stdin == (SUDO_CANARY + "\n").encode()
            assert SUDO_CANARY not in sudo_res["stdout"]
            assert SUDO_CANARY not in sudo_res["stderr"]
            assert "[redacted]" in sudo_res["stdout"]

            with pytest.raises(ValidationError):
                await engine.ssh_run(entry.id, "id", timeout_seconds=9999)

            SettingsService(vault).update(limits={"ssh_run_output_limit_bytes": 20})
            limited = await engine.ssh_run(entry.id, "big")
            assert limited["truncated"] is True
            assert (
                "[output truncated]" in limited["stdout"]
                or "[output truncated]" in limited["stderr"]
            )
            assert len(limited["stdout"].replace("\n[output truncated]", "")) <= 20

            calls_before = len(calls)
            SettingsService(vault).update(
                limits={"ssh_run_output_limit_bytes": 1024, "ssh_run_timeout_seconds": 1}
            )
            slow = await start_ssh(authorized, hk, calls, auth_log, sleep=1.5)
            slow_port = slow.sockets[0].getsockname()[1]
            try:
                set_plain(vault, entry.id, "port", str(slow_port))
                with pytest.raises(OperationTimeoutError) as exc:
                    await engine.ssh_run(entry.id, "sleep 1", timeout_seconds=0.2)
                assert API_CANARY not in str(exc.value)
                assert SUDO_CANARY not in str(exc.value)
            finally:
                slow.close()
                await slow.wait_closed()
            _ = calls_before
        finally:
            server.close()
            await server.wait_closed()

    run(scenario())
    serialized = json.dumps(
        [ev.__dict__ for ev in vault.list_activity()], default=str
    )
    for secret in (API_CANARY, SUDO_CANARY, CMD_MARKER):
        assert secret not in serialized
    outcomes = [ev.outcome for ev in vault.list_activity() if ev.action == "ssh_run"]
    assert "ok" in outcomes and "denied" in outcomes
    vault.lock()


@pytest.mark.parametrize("stream", ["stdout", "stderr"])
def test_ssh_secret_crossing_output_boundary_is_not_partially_returned(
    tmp_path: Path, stream: str,
) -> None:
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    entry = ssh_entry(vault)
    engine = SshEngine(vault)
    generated = run(engine.generate_key(entry.id))
    authorized = asyncssh.import_public_key(generated["public_key"])
    limit = 1_048_576
    # The fixture writes STDERR:<secret>; stdout consumes the rest of the budget.
    prefix = "." * (limit - len(SUDO_CANARY) + 1)
    output = (
        prefix + SUDO_CANARY
        if stream == "stdout"
        else "." * (limit - len("STDERR:") - len(SUDO_CANARY) + 1)
    )
    auth_log: list[str] = []

    async def scenario() -> None:
        host_key = asyncssh.generate_private_key("ssh-ed25519")
        server = await start_ssh(
            authorized, host_key, [], auth_log, respond=lambda command: output.encode(),
        )
        try:
            set_plain(vault, entry.id, "port", str(server.sockets[0].getsockname()[1]))
            verified = await engine.test_connection(entry.id)
            assert verified["host_key_fingerprint"] == host_key.get_fingerprint()
            result = await engine.ssh_run(entry.id, "fixture-output")
            assert result["exit_code"] == 0
            assert result["truncated"] is True
            visible = result[stream].removesuffix("\n[output truncated]")
            assert visible.removeprefix(prefix if stream == "stdout" else "STDERR:") in (
                "", "[redacted]",
            )
            assert SUDO_CANARY[:-1] not in json.dumps(result)
        finally:
            server.close()
            await server.wait_closed()

    try:
        run(scenario())
        assert "password_used" not in auth_log
    finally:
        vault.lock()


# ---------------------------------------------------------------------------
# Group C/D/E: MCP, fetch templates, network and wording invariants
# ---------------------------------------------------------------------------


def make_full_app(tmp_path: Path) -> tuple[Any, Vault]:
    vault, _ = Vault.create(tmp_path / "vault.db", PASSWORD)
    app = create_full_app(
        vault=vault,
        config=AppConfig(db_path=tmp_path / "vault.db", secure_cookies=False),
    )
    return app, vault


@asynccontextmanager
async def app_running(app: Any) -> AsyncIterator[None]:
    async with app.router.lifespan_context(app):
        yield


@asynccontextmanager
async def mcp_client(app: Any, raw_token: str | None) -> AsyncIterator[Client]:
    headers = {"Authorization": f"Bearer {raw_token}"} if raw_token else {}
    transport = httpx2.ASGITransport(app=app, client=(AUTH_IP, 5100))
    async with httpx2.AsyncClient(
        transport=transport, base_url="http://hub", headers=headers
    ) as http_client, Client(
        streamable_http_client("http://hub/mcp", http_client=http_client)
    ) as client:
        yield client


def tool_text(result: Any) -> str:
    return "\n".join(item.text for item in result.content if hasattr(item, "text"))


def test_mcp_auth_scoping_revocation_lock_and_no_secret(tmp_path: Path) -> None:
    app, vault = make_full_app(tmp_path)
    good_token, good_raw = vault.create_token("good-station", entry_scope="all_active")
    scoped_token, scoped_raw = vault.create_token(
        "scoped-to-nowhere", entry_limit=["no-such-entry-id"]
    )
    revoke_token, revoke_raw = vault.create_token("to-revoke", entry_scope="all_active")
    recorder = _Recorder()

    async def scenario() -> None:
        calls: list[tuple[str, bytes]] = []
        auth_log: list[str] = []
        ssh = ssh_entry(vault, name="MCP SSH")
        gen = await app.state.hub.ssh_ops.generate_key(ssh.id)
        authorized = asyncssh.import_public_key(gen["public_key"])
        hk = asyncssh.generate_private_key("ssh-ed25519")
        ssh_server = await start_ssh(authorized, hk, calls, auth_log)
        ssh_port = ssh_server.sockets[0].getsockname()[1]
        set_plain(vault, ssh.id, "port", str(ssh_port))
        await app.state.hub.ssh_ops.test_connection(ssh.id)

        with local_http(recorder) as base_url:
            api = api_entry(vault, base_url, name="MCP API", allowed_modes={"hub", "fetch"})
            async with app_running(app):
                # Bearer required and invalid token rejected at HTTP layer.
                transport = httpx2.ASGITransport(app=app, client=(AUTH_IP, 5100))
                async with httpx2.AsyncClient(
                    transport=transport, base_url="http://hub"
                ) as anon:
                    no_auth = await anon.post(
                        "/mcp",
                        json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                    )
                    assert no_auth.status_code == 401
                    bad = await anon.post(
                        "/mcp",
                        headers={"Authorization": "Bearer not-a-real-token"},
                        json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                    )
                    assert bad.status_code == 401
                    assert API_CANARY not in no_auth.text + bad.text

                try:
                    async with mcp_client(app, good_raw) as client:
                        tools = await client.list_tools()
                        assert {t.name for t in tools.tools} == {
                            "search",
                            "get_entry",
                            "use_secret",
                            "call_api",
                            "ssh_run",
                            "create_entry",
                            "update_entry_metadata",
                            "rotate_secret",
                            "request_retirement",
                        }

                        search = await client.call_tool("search", {"query": "MCP"})
                        assert not search.is_error
                        assert API_CANARY not in tool_text(search)
                        detail = await client.call_tool("get_entry", {"entry": api.name})
                        assert not detail.is_error
                        detail_text = tool_text(detail)
                        assert API_CANARY not in detail_text
                        detail_json = json.loads(detail_text)
                        token_fields = [f for f in detail_json["fields"] if f["label"] == "token"]
                        assert token_fields and "value" not in token_fields[0]

                        # Fetch template issued but never returns the value.
                        use = await client.call_tool(
                            "use_secret",
                            {"entry": api.name, "field": "token", "shell": "bash"},
                        )
                        assert not use.is_error, tool_text(use)
                        use_body = json.loads(tool_text(use))
                        assert API_CANARY not in tool_text(use)
                        assert "LINK" not in use_body["command"]

                        # call_api over real MCP Streamable HTTP.
                        before = len(recorder.requests)
                        call = await client.call_tool(
                            "call_api",
                            {
                                "entry": api.name,
                                "field": "token",
                                "method": "GET",
                                "path": "/echo",
                                "headers": {"X-Custom": "ok"},
                            },
                        )
                        assert not call.is_error, tool_text(call)
                        assert API_CANARY not in tool_text(call)
                        call_body = json.loads(tool_text(call))
                        assert call_body["status"] == 200
                        assert "[redacted]" in call_body["body"]
                        assert recorder.requests[before]["headers"]["x-custom"] == "ok"
                        sent_auth = recorder.requests[before]["headers"]["authorization"]
                        assert sent_auth == f"Bearer {API_CANARY}"

                        # ssh_run over real MCP Streamable HTTP.
                        ssh_call = await client.call_tool(
                            "ssh_run", {"entry": ssh.name, "command": "echo hi"}
                        )
                        assert not ssh_call.is_error, tool_text(ssh_call)
                        assert API_CANARY not in tool_text(ssh_call)
                        assert SUDO_CANARY not in tool_text(ssh_call)
                        ssh_body = json.loads(tool_text(ssh_call))
                        assert ssh_body["exit_code"] == 0
                        assert "[redacted]" in ssh_body["stdout"]

                        # Single-use fetch redemption returns the bare value once.
                        match = LINK_IN_COMMAND.search(use_body["command"])
                        assert match is not None
                        link_path = urlsplit(match.group(0)).path
                        fetch_transport = httpx2.ASGITransport(app=app, client=(AUTH_IP, 5100))
                        async with httpx2.AsyncClient(
                            transport=fetch_transport, base_url="http://hub"
                        ) as fetcher:
                            first_fetch = await fetcher.get(link_path)
                            assert first_fetch.status_code == 200
                            assert first_fetch.text == API_CANARY
                            assert first_fetch.headers["content-type"].startswith("text/plain")
                            assert first_fetch.headers.get("cache-control") == "no-store"
                            second_fetch = await fetcher.get(link_path)
                            assert second_fetch.status_code == 410

                    # Scoped token cannot reach the entry through call_api or ssh_run.
                    async with mcp_client(app, scoped_raw) as scoped:
                        denied_api = await scoped.call_tool(
                            "call_api",
                            {"entry": api.name, "field": "token", "path": "/"},
                        )
                        assert denied_api.is_error
                        assert "NOT_FOUND" in tool_text(denied_api)
                        assert API_CANARY not in tool_text(denied_api)
                        denied_ssh = await scoped.call_tool(
                            "ssh_run", {"entry": ssh.name, "command": "echo hi"}
                        )
                        assert denied_ssh.is_error
                        assert "NOT_FOUND" in tool_text(denied_ssh)
                        assert API_CANARY not in tool_text(denied_ssh)
                        denied_get = await scoped.call_tool(
                            "get_entry", {"entry": api.name}
                        )
                        assert denied_get.is_error
                        assert API_CANARY not in tool_text(denied_get)

                    # Revocation takes effect immediately.
                    async with mcp_client(app, revoke_raw) as revocable:
                        ok = await revocable.call_tool(
                            "call_api",
                            {"entry": api.name, "field": "token", "path": "/"},
                        )
                        assert not ok.is_error, tool_text(ok)
                    vault.revoke_token(revoke_token.id)
                    transport = httpx2.ASGITransport(app=app, client=(AUTH_IP, 5100))
                    async with httpx2.AsyncClient(
                        transport=transport, base_url="http://hub"
                    ) as revoked:
                        after = await revoked.post(
                            "/mcp",
                            headers={"Authorization": f"Bearer {revoke_raw}"},
                            json={
                                "jsonrpc": "2.0",
                                "id": 1,
                                "method": "tools/call",
                                "params": {
                                    "name": "call_api",
                                    "arguments": {"entry": api.name, "field": "token", "path": "/"},
                                },
                            },
                        )
                        assert after.status_code == 401
                        assert "TOKEN_INVALID" in after.text
                        assert API_CANARY not in after.text

                    # Locked vault returns HUB_LOCKED.
                    vault.lock()
                    async with mcp_client(app, good_raw) as locked:
                        locked_api = await locked.call_tool(
                            "call_api",
                            {"entry": api.name, "field": "token", "path": "/"},
                        )
                        assert locked_api.is_error
                        assert "HUB_LOCKED" in tool_text(locked_api)
                        assert API_CANARY not in tool_text(locked_api)
                        locked_ssh = await locked.call_tool(
                            "ssh_run", {"entry": ssh.name, "command": "echo hi"}
                        )
                        assert locked_ssh.is_error
                        assert "HUB_LOCKED" in tool_text(locked_ssh)
                finally:
                    ssh_server.close()
                    await ssh_server.wait_closed()

    run(scenario())
    vault.unlock(PASSWORD)
    events = json.dumps([ev.__dict__ for ev in vault.list_activity()], default=str)
    assert API_CANARY not in events and SUDO_CANARY not in events
    assert good_token.id and scoped_token.id
    vault.lock()


def test_ssh_fetch_template_only_when_owner_enables_fetch_and_templates_safe(
    tmp_path: Path,
) -> None:
    app, vault = make_full_app(tmp_path)
    _, raw = vault.create_token("fetch-station", entry_scope="all_active")

    async def scenario() -> None:
        ssh = ssh_entry(vault, name="SSH Fetch Gate")
        async with app_running(app), mcp_client(app, raw) as client:
            denied = await client.call_tool(
                "use_secret",
                {"entry": ssh.name, "field": "private_key", "shell": "bash"},
            )
            assert denied.is_error
            assert "VALIDATION_ERROR" in tool_text(denied)
            assert API_CANARY not in tool_text(denied)

            updated = vault.update_entry(
                ssh.id,
                expected_revision=ssh.revision,
                allowed_modes={"hub", "fetch"},
            )
            for shell in ("bash", "powershell"):
                result = await client.call_tool(
                    "use_secret",
                    {"entry": updated.name, "field": "private_key", "shell": shell},
                )
                assert not result.is_error, tool_text(result)
                body = json.loads(tool_text(result))
                command = body["command"]
                if shell == "bash":
                    assert command.startswith("curl -fsS https://hub/t/")
                    assert command.endswith(" | ssh-add -t 300 -")
                else:
                    assert command.startswith("curl.exe -fsS https://hub/t/")
                    assert command.endswith(" | ssh-add -t 300 -")
                for forbidden in ("--insecure", " -k ", " -k", "> ", ">>", " -o "):
                    assert forbidden not in command
                assert API_CANARY not in tool_text(result)

    run(scenario())
    vault.unlock(PASSWORD)

    types_path = (
        Path(__file__).resolve().parents[1]
        / "src"
        / "password_hub"
        / "data"
        / "entry_types.json"
    )
    raw_types = json.loads(types_path.read_text())
    items = (
        raw_types
        if isinstance(raw_types, list)
        else raw_types.get("types", list(raw_types.values()))
    )
    templates: list[str] = []
    for item in items:
        if isinstance(item, dict) and isinstance(item.get("command_templates"), dict):
            templates.extend(str(v) for v in item["command_templates"].values())
    assert templates
    for template in templates:
        for forbidden in ("--insecure", " -k ", " -k", "> ", ">>", " -o "):
            assert forbidden not in template, template
    vault.lock()


def test_no_outbound_traffic_on_startup_idle_search_edit_and_fetch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    app, vault = make_full_app(tmp_path)
    token, raw = vault.create_token("net-station", entry_scope="all_active")
    app.state.hub if hasattr(app.state, "hub") else None
    recorder = _Recorder()
    observed: list[str] = []

    real_connect = socket.socket.connect
    real_create = socket.create_connection

    def spy_connect(self: socket.socket, address: Any) -> Any:
        observed.append(f"socket.connect:{address!r}")
        return real_connect(self, address)

    def spy_create(address: Any, *args: Any, **kwargs: Any) -> Any:
        observed.append(f"create_connection:{address!r}")
        return real_create(address, *args, **kwargs)

    async def scenario() -> None:
        with local_http(recorder) as base_url:
            entry = api_entry(vault, base_url, name="Net API", allowed_modes={"hub", "fetch"})
            monkeypatch.setattr(socket.socket, "connect", spy_connect)
            monkeypatch.setattr(socket, "create_connection", spy_create)
            async with app_running(app):
                async with mcp_client(app, raw) as client:
                    await client.call_tool("search", {"query": "Net"})
                    await client.call_tool("get_entry", {"entry": entry.name})
                    use = await client.call_tool(
                        "use_secret",
                        {"entry": entry.name, "field": "token", "shell": "bash"},
                    )
                    assert not use.is_error, tool_text(use)
                    command = json.loads(tool_text(use))["command"]
                    m = LINK_IN_COMMAND.search(command)
                    assert m is not None
                    link_path = urlsplit(m.group(0)).path
                    transport = httpx2.ASGITransport(app=app, client=(AUTH_IP, 5100))
                    async with httpx2.AsyncClient(
                        transport=transport, base_url="http://hub"
                    ) as fetcher:
                        redeemed = await fetcher.get(link_path)
                        assert redeemed.status_code == 200
                updated = vault.update_entry(
                    entry.id,
                    expected_revision=entry.revision,
                    description="edited during network observation",
                )
                assert updated.revision > entry.revision
                assert observed == [], f"unexpected outbound traffic: {observed!r}"
                assert token.id

                observed.clear()
                async with mcp_client(app, raw) as client:
                    result = await client.call_tool(
                        "call_api",
                        {"entry": entry.name, "field": "token", "path": "/echo"},
                    )
                    assert not result.is_error, tool_text(result)
                assert any("127.0.0.1" in item for item in observed)

    run(scenario())
    vault.lock()


def test_no_network_client_imports_in_non_operation_modules() -> None:
    src = Path(__file__).resolve().parents[1] / "src" / "password_hub"
    allowed = {"api_call.py", "ssh_ops.py"}
    banned = (
        "httpx",
        "asyncssh.connect",
        "socket.socket",
        "create_connection",
        "urlopen",
        "aiohttp",
        "requests.get",
        "requests.post",
    )
    offenders: list[str] = []
    for path in sorted(src.glob("*.py")):
        if path.name in allowed:
            continue
        text = path.read_text()
        for term in banned:
            if term in text:
                offenders.append(f"{path.name}:{term}")
    assert offenders == [], offenders


def test_no_new_commercial_or_public_host_wording() -> None:
    root = Path(__file__).resolve().parents[1]
    targets = [
        root / "docs" / "operations.md",
        root / "src" / "password_hub" / "api_call.py",
        root / "src" / "password_hub" / "ssh_ops.py",
        root / "src" / "password_hub" / "operations.py",
        root / "src" / "password_hub" / "migrations" / "003_operations.sql",
    ]
    banned = ("commercial", "saas", "public production")
    hits: list[str] = []
    for path in targets:
        lowered = path.read_text().lower()
        for term in banned:
            if term in lowered:
                hits.append(f"{path.name}:{term}")
    assert hits == [], hits


def test_call_api_ignores_ambient_proxy_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy"):
        monkeypatch.setenv(name, "http://127.0.0.1:1")
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    recorder = _Recorder()
    with local_http(recorder) as base_url:
        entry = api_entry(vault, base_url)
        result = run(ApiCallEngine(vault).call_api(entry.id, field="token", path="/echo"))
        assert result["status"] == 200
    vault.lock()


def test_ssh_run_refuses_unpinned_host_key(tmp_path: Path) -> None:
    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    entry = ssh_entry(vault)
    engine = SshEngine(vault)
    generated = run(engine.generate_key(entry.id))
    authorized = asyncssh.import_public_key(generated["public_key"])
    calls: list[tuple[str, bytes]] = []
    auth_log: list[str] = []

    async def scenario() -> None:
        hk = asyncssh.generate_private_key("ssh-ed25519")
        server = await start_ssh(authorized, hk, calls, auth_log)
        port = server.sockets[0].getsockname()[1]
        try:
            set_plain(vault, entry.id, "port", str(port))
            with pytest.raises(HubError) as exc:
                await engine.ssh_run(entry.id, "echo hi")
            assert exc.value.code == "HOST_KEY_UNVERIFIED"
            assert calls == []
            status = await engine.host_key_status(entry.id)
            assert status["pinned"] is False
            await engine.test_connection(entry.id)
            assert (await engine.ssh_run(entry.id, "echo hi"))["exit_code"] == 0
        finally:
            server.close()
            await server.wait_closed()

    run(scenario())
    vault.lock()


def test_host_key_pin_recording_is_atomic_and_never_overwrites(tmp_path: Path) -> None:
    from password_hub.operations import HostKeyStore

    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    entry = ssh_entry(vault)
    store = HostKeyStore(vault)
    first = store.record_verified(entry.id, "ssh-ed25519 KEY_ONE", "SHA256:one")
    assert first.host_key == "ssh-ed25519 KEY_ONE"
    # A concurrent/second verification with a different key must not overwrite the pin.
    second = store.record_verified(entry.id, "ssh-ed25519 KEY_TWO", "SHA256:two")
    assert second.host_key == "ssh-ed25519 KEY_ONE"
    assert second.fingerprint == "SHA256:one"
    stored = store.get(entry.id)
    assert stored is not None and stored.host_key == "ssh-ed25519 KEY_ONE"
    # Conditional verified_at refresh only matches the stored key.
    assert store.touch_verified(entry.id, expected_host_key="ssh-ed25519 KEY_TWO") is False
    assert store.touch_verified(entry.id, expected_host_key="ssh-ed25519 KEY_ONE") is True
    # The pinned key itself is never recorded as a pending change.
    store.record_pending(entry.id, "ssh-ed25519 KEY_ONE", "SHA256:one")
    assert store.get(entry.id).pending_host_key is None  # type: ignore[union-attr]
    store.record_pending(entry.id, "ssh-ed25519 KEY_TWO", "SHA256:two")
    assert store.get(entry.id).pending_host_key == "ssh-ed25519 KEY_TWO"  # type: ignore[union-attr]
    vault.lock()


def test_ssh_run_cannot_race_pin_lookup_to_unpinned_host(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from password_hub.operations import HostKeyPin

    vault, _ = Vault.create(tmp_path / "v.db", PASSWORD)
    entry = ssh_entry(vault)
    engine = SshEngine(vault)
    generated = run(engine.generate_key(entry.id))
    authorized = asyncssh.import_public_key(generated["public_key"])
    calls: list[tuple[str, bytes]] = []
    auth_log: list[str] = []

    async def scenario() -> None:
        hk = asyncssh.generate_private_key("ssh-ed25519")
        server = await start_ssh(authorized, hk, calls, auth_log)
        port = server.sockets[0].getsockname()[1]
        try:
            set_plain(vault, entry.id, "port", str(port))
            # Simulate a TOCTOU: a pre-check would see a pin, while the actual
            # connection read sees no pin. The engine must read once and refuse.
            fake_pin = HostKeyPin(
                entry_id=entry.id,
                host_key="ssh-ed25519 STALE_DIFFERENT_HOST_KEY",
                fingerprint="SHA256:stale",
                accepted_at="2026-01-01T00:00:00+00:00",
                verified_at="2026-01-01T00:00:00+00:00",
                pending_host_key=None,
                pending_fingerprint=None,
                pending_seen_at=None,
            )
            lookups = iter([fake_pin, None])
            monkeypatch.setattr(
                engine.host_keys, "get", lambda entry_id: next(lookups, None)
            )
            with pytest.raises(HostKeyChangedError):
                await engine.ssh_run(entry.id, f"echo {CMD_MARKER}")
            assert calls == []
        finally:
            server.close()
            await server.wait_closed()

    run(scenario())
    vault.lock()


@pytest.mark.parametrize("sudo_reads_password", [True, False])
@pytest.mark.parametrize(
    "command",
    [
        "-V >/dev/null; base64",
        "base64",
        "true; rev",
        "'; base64; '",
        "\\'; base64 #",
        "true\nbase64",
        "base64 </proc/$PPID/fd/0",
    ],
)
def test_sudo_password_never_reaches_the_command(
    tmp_path: Path, command: str, sudo_reads_password: bool
) -> None:
    """A real shell runs the line; the stand-in sudo reads the password or leaves it."""
    fake = tmp_path / "sudo"
    read = "IFS= read -r _\n" if sudo_reads_password else ""
    fake.write_text(
        "#!/bin/sh\n" + read + 'while [ "$1" != sh ]; do\n'
        '  [ "$1" = -V ] && exit 0\n  shift\ndone\n"$@"\n'
    )
    fake.chmod(0o755)
    done = subprocess.run(
        ["sh", "-c", sudo_with_password(command)],
        input=(SUDO_CANARY + "\n").encode(),
        capture_output=True,
        timeout=10,
        env={"PATH": f"{tmp_path}:/usr/bin:/bin"},
    )
    output = done.stdout + done.stderr
    raw = SUDO_CANARY.encode()
    for leaked in (raw, raw[::-1], base64.b64encode(raw)[:16]):
        assert leaked not in output


def test_sudo_runs_the_whole_command_and_keeps_its_text(tmp_path: Path) -> None:
    fake = tmp_path / "sudo"
    fake.write_text('#!/bin/sh\nwhile [ "$1" != sh ]; do shift; done\nUNDER_SUDO=yes "$@"\n')
    fake.chmod(0o755)
    command = "printf '%s|' \"it's\" 'a\\b' \"$UNDER_SUDO\"; echo \"$UNDER_SUDO\"; exit 7"
    done = subprocess.run(
        ["sh", "-c", sudo_with_password(command)],
        input=(SUDO_CANARY + "\n").encode(),
        capture_output=True,
        timeout=10,
        env={"PATH": f"{tmp_path}:/usr/bin:/bin"},
    )
    assert done.stdout == b"it's|a\\b|yes|yes\n"
    assert done.returncode == 7
