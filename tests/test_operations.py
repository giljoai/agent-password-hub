from __future__ import annotations

import asyncio
import base64
import warnings
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import asyncssh
import httpx
import pytest

from password_hub import SettingsService, Vault
from password_hub.api_call import ApiCallEngine
from password_hub.errors import (
    BadKeyFormatError,
    HeaderOverrideRefusedError,
    HostKeyChangedError,
    HostKeyUnverifiedError,
    HostMismatchError,
    HubModeNotAllowedError,
    NotFoundError,
    OperationTimeoutError,
    PassphraseProtectedKeyError,
    RedirectRefusedError,
    SudoNotAllowedError,
    ValidationError,
    WritesNotAllowedError,
)
from password_hub.ssh_ops import SshEngine

warnings.filterwarnings("ignore", category=DeprecationWarning)

CANARY = "SYNTH_OPERATIONS_CANARY_a1b2c3d4e5f6"


def _api_entry(
    vault: Vault,
    *,
    name: str = "API Entry",
    base_url: str = "https://api.example.test",
    extra_fields: list[dict[str, Any]] | None = None,
    allowed_modes: set[str] | None = None,
) -> Any:
    fields: list[dict[str, Any]] = [
        {"label": "service", "kind": "plain", "value": "svc"},
        {"label": "base_url", "kind": "plain", "value": base_url},
        {"label": "token", "kind": "secret", "value": CANARY, "description": "token"},
    ]
    for item in extra_fields or []:
        fields.append(item)
    return vault.create_entry(
        name=name,
        entry_type="api_key_or_token",
        fields=fields,
        allowed_modes=allowed_modes,
    )


def _mock_client(handler: Callable[[httpx.Request], httpx.Response]) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(handler), follow_redirects=False)


def _run(coro: Awaitable[Any]) -> Any:
    return asyncio.run(coro)  # type: ignore[arg-type]


def test_bearer_and_response_redaction_and_activity(vault: Vault) -> None:
    entry = _api_entry(vault)
    engine = ApiCallEngine(vault)
    seen: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["auth"] = request.headers.get("authorization")
        seen["host"] = request.headers.get("host")
        return httpx.Response(
            200,
            headers={"X-Echo": f"token={CANARY}", "Set-Cookie": "sid=abc"},
            content=f"hello {CANARY} world".encode(),
        )

    async def scenario() -> dict[str, Any]:
        async with _mock_client(handler) as client:
            return await engine.call_api(
                entry.id, field="token", method="get", path="/v1/ping",
                query={"q": "x"}, client=client, source_address="10.0.0.5",
            )

    result = _run(scenario())
    assert result["status"] == 200
    assert seen["auth"] == f"Bearer {CANARY}"
    assert seen["url"].startswith("https://api.example.test/v1/ping?q=x")
    assert CANARY not in result["body"] and "[redacted]" in result["body"]
    assert CANARY not in str(result["headers"])
    assert "set-cookie" not in {k.lower() for k in result["headers"]}
    assert result["truncated"] is False
    events = vault.list_activity()
    ev = next(e for e in events if e.action == "call_api")
    assert ev.outcome == "ok" and ev.entry_id == entry.id and ev.field == "token"
    assert ev.source_address == "10.0.0.5"
    assert CANARY not in str([e.__dict__ for e in events])


def test_attachment_modes(vault: Vault) -> None:
    def make_handler(captured: dict[str, Any]) -> Callable[[httpx.Request], httpx.Response]:
        def handler(request: httpx.Request) -> httpx.Response:
            captured["headers"] = dict(request.headers)
            captured["query"] = parse_qs(urlsplit(str(request.url)).query)
            return httpx.Response(200, content=b"ok")
        return handler

    async def run_entry(entry: Any) -> dict[str, Any]:
        captured: dict[str, Any] = {}
        async with _mock_client(make_handler(captured)) as client:
            await ApiCallEngine(vault).call_api(
                entry.id, field="token", path="/", client=client
            )
        return captured

    basic = _api_entry(
        vault, name="Basic", extra_fields=[
            {"label": "attach_mode", "kind": "plain", "value": "basic"},
            {"label": "username", "kind": "plain", "value": "alice"},
        ],
    )
    captured = _run(run_entry(basic))
    expected = "Basic " + base64.b64encode(f"alice:{CANARY}".encode()).decode()
    assert captured["headers"]["authorization"] == expected

    header = _api_entry(
        vault, name="Header", extra_fields=[
            {"label": "attach_mode", "kind": "plain", "value": "header"},
            {"label": "header_name", "kind": "plain", "value": "X-Api-Key"},
            {"label": "header_prefix", "kind": "plain", "value": "Token "},
        ],
    )
    captured = _run(run_entry(header))
    assert captured["headers"]["x-api-key"] == f"Token {CANARY}"

    query = _api_entry(
        vault, name="Query", extra_fields=[
            {"label": "attach_mode", "kind": "plain", "value": "query"},
            {"label": "query_param_name", "kind": "plain", "value": "api_key"},
        ],
    )
    captured = _run(run_entry(query))
    assert captured["query"]["api_key"] == [CANARY]


def test_host_redirect_writes_and_override_refusals(vault: Vault) -> None:
    entry = _api_entry(
        vault,
        name="Read Only",
        extra_fields=[{"label": "allow_writes", "kind": "plain", "value": "false"}],
    )
    engine = ApiCallEngine(vault)
    called = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        called["n"] += 1
        return httpx.Response(200, content=b"ok")

    async def scenario() -> None:
        async with _mock_client(handler) as client:
            with pytest.raises(HostMismatchError):
                await engine.call_api(
                    entry.id, field="token", path="https://evil.test/steal", client=client
                )
            with pytest.raises(HostMismatchError):
                await engine.call_api(
                    entry.id, field="token", path="//evil.test/steal", client=client
                )
            with pytest.raises(WritesNotAllowedError):
                await engine.call_api(
                    entry.id, field="token", method="POST", path="/x", body="b", client=client
                )
            with pytest.raises(HeaderOverrideRefusedError):
                await engine.call_api(
                    entry.id, field="token", path="/", headers={"Host": "evil.test"},
                    client=client,
                )
            with pytest.raises(HeaderOverrideRefusedError):
                await engine.call_api(
                    entry.id, field="token", path="/",
                    headers={"Authorization": "Bearer attacker"}, client=client,
                )
            with pytest.raises(ValidationError):
                await engine.call_api(
                    entry.id, field="token", path="/?token=leak", client=client
                )
            same = await engine.call_api(entry.id, field="token", path="/ok", client=client)
            assert same["status"] == 200

    _run(scenario())
    assert called["n"] == 1
    actions = [e for e in vault.list_activity() if e.action == "call_api"]
    assert any(e.outcome == "denied" for e in actions)


def test_writes_allowed_and_redirect_refused(vault: Vault) -> None:
    entry = _api_entry(
        vault,
        name="Writer",
        extra_fields=[{"label": "allow_writes", "kind": "plain", "value": "true"}],
    )
    engine = ApiCallEngine(vault)

    def redirect(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "https://evil.test/other"})

    async def scenario() -> None:
        async with _mock_client(lambda r: httpx.Response(201, content=b"made")) as client:
            result = await engine.call_api(
                entry.id, field="token", method="POST", path="/items", body="x",
                client=client,
            )
            assert result["status"] == 201
        async with _mock_client(redirect) as client:
            with pytest.raises(RedirectRefusedError):
                await engine.call_api(entry.id, field="token", path="/redir", client=client)

    _run(scenario())


def test_body_limit_and_timeout(vault: Vault) -> None:
    entry = _api_entry(vault)
    SettingsService(vault).update(limits={"call_api_body_limit_bytes": 32})
    engine = ApiCallEngine(vault)

    async def scenario() -> None:
        async with _mock_client(lambda r: httpx.Response(200, content=b"a" * 100)) as client:
            result = await engine.call_api(entry.id, field="token", path="/", client=client)
        assert result["truncated"] is True
        assert result["body"].endswith("[response truncated]")
        assert result["body"].startswith("a" * 32)

        def timeout_handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ReadTimeout("slow", request=request)

        async with _mock_client(timeout_handler) as client:
            with pytest.raises(OperationTimeoutError) as exc:
                await engine.call_api(entry.id, field="token", path="/", client=client)
        assert CANARY not in str(exc.value)

    _run(scenario())


def test_hub_mode_required_and_token_access(vault: Vault) -> None:
    entry = _api_entry(vault, name="Fetch Only", allowed_modes={"fetch"})
    engine = ApiCallEngine(vault)

    async def scenario() -> None:
        async with _mock_client(lambda r: httpx.Response(200, content=b"ok")) as client:
            with pytest.raises(HubModeNotAllowedError):
                await engine.call_api(entry.id, field="token", path="/", client=client)

    _run(scenario())
    allowed = _api_entry(vault, name="Restricted Token")
    token, raw = vault.create_token("no-access", entry_limit=["someone-else"])
    _ = raw

    async def scenario2() -> None:
        async with _mock_client(lambda r: httpx.Response(200, content=b"ok")) as client:
            with pytest.raises(NotFoundError):
                await engine.call_api(
                    allowed.id, field="token", path="/", token=token, client=client
                )

    _run(scenario2())


class _SSHServer(asyncssh.SSHServer):
    def __init__(self, authorized: asyncssh.SSHKey, calls: list[tuple[str, bytes]]):
        self.authorized = authorized
        self.calls = calls

    def begin_auth(self, username: str) -> bool:
        return True

    def public_key_auth_supported(self) -> bool:
        return True

    def validate_public_key(self, username: str, key: asyncssh.SSHKey) -> bool:
        return key == self.authorized


async def _start_ssh(
    *,
    authorized: asyncssh.SSHKey,
    host_key: asyncssh.SSHKey,
    calls: list[tuple[str, bytes]],
    respond: Callable[[str], bytes] | None = None,
    sleep: float = 0.0,
    sudo_refusal: str = "",
) -> asyncssh.SSHAcceptor:
    async def handle(process: Any) -> None:
        cmd_raw = process.command
        cmd = cmd_raw.decode() if isinstance(cmd_raw, bytes) else str(cmd_raw)
        data = b""
        if process.stdin is not None and cmd.startswith("sudo"):
            try:
                raw = await process.stdin.read()
                data = raw.encode() if isinstance(raw, str) else bytes(raw)
            except Exception:
                data = b""
        calls.append((cmd, data))
        if sleep:
            await asyncio.sleep(sleep)
        out = respond(cmd) if respond is not None else f"ok:{cmd}".encode()
        try:
            if sudo_refusal and cmd.startswith("sudo"):
                process.stderr.write(sudo_refusal)
                process.exit(1)
                return
            process.stdout.write(out.decode("utf-8", errors="replace"))
            process.stderr.write("")
            process.exit(0)
        except Exception:
            pass

    def process_factory(process: Any) -> Any:
        asyncio.ensure_future(handle(process))
        return process

    return await asyncssh.create_server(
        lambda: _SSHServer(authorized, calls),
        "127.0.0.1",
        0,
        server_host_keys=[host_key],
        process_factory=process_factory,
    )


def _ssh_entry(vault: Vault, *, name: str = "SSH Box") -> Any:
    return vault.create_entry(
        name=name,
        entry_type="ssh_access",
        fields=[
            {"label": "host", "kind": "plain", "value": "127.0.0.1"},
            {"label": "port", "kind": "plain", "value": "22"},
            {"label": "username", "kind": "plain", "value": "tester"},
            {"label": "private_key", "kind": "secret", "value": "placeholder"},
            {"label": "sudo_password", "kind": "secret", "value": CANARY},
        ],
    )


def _update_plain(vault: Vault, entry_id: str, label: str, value: str) -> Any:
    entry = vault.get_entry(entry_id)
    return vault.update_entry(
        entry.id,
        expected_revision=entry.revision,
        fields=[{"label": label, "kind": "plain", "value": value}],
    )


def _set_port(vault: Vault, entry_id: str, port: int) -> Any:
    return _update_plain(vault, entry_id, "port", str(port))


def test_ssh_key_generate_import_and_bad_keys(vault: Vault) -> None:
    entry = _ssh_entry(vault)
    engine = SshEngine(vault)
    generated = _run(engine.generate_key(entry.id))
    assert generated["public_key"].startswith("ssh-ed25519 ")
    assert generated["algorithm"] == "ssh-ed25519"
    assert "PRIVATE KEY" not in str(generated)
    stored = vault.get_entry(entry.id, reveal_secrets=True)
    priv = next(f.value for f in stored.fields if f.label == "private_key")
    assert isinstance(priv, str) and "BEGIN OPENSSH PRIVATE KEY" in priv
    assert priv != generated["public_key"]
    # public key can be parsed and matches stored private key
    pub = asyncssh.import_public_key(generated["public_key"])
    assert pub.get_fingerprint() == generated["fingerprint"]

    with pytest.raises(BadKeyFormatError):
        _run(engine.import_key(entry.id, "not a key"))
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    enc_text = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.BestAvailableEncryption(b"hunter2"),
    ).decode()
    with pytest.raises(PassphraseProtectedKeyError):
        _run(engine.import_key(entry.id, enc_text))
    imported = _run(engine.import_key(entry.id, priv))
    assert imported["public_key"] == generated["public_key"]
    actions = [e.action for e in vault.list_activity()]
    assert "ssh_key_generated" in actions and "ssh_key_imported" in actions
    assert CANARY not in str([e.__dict__ for e in vault.list_activity()])


def test_ssh_test_connection_host_key_change_and_accept(vault: Vault) -> None:
    entry = _ssh_entry(vault)
    engine = SshEngine(vault)
    generated = _run(engine.generate_key(entry.id))
    authorized = asyncssh.import_public_key(generated["public_key"])
    calls: list[tuple[str, bytes]] = []

    async def scenario() -> None:
        host_key1 = asyncssh.generate_private_key("ssh-ed25519")
        server1 = await _start_ssh(
            authorized=authorized, host_key=host_key1, calls=calls
        )
        port1 = server1.sockets[0].getsockname()[1]
        try:
            _set_port(vault, entry.id, port1)
            first = await engine.test_connection(entry.id)
            assert first["ok"] is True
            assert first["host_key_fingerprint"] == host_key1.get_fingerprint()
            second = await engine.test_connection(entry.id)
            assert second["ok"] is True
            status = await engine.host_key_status(entry.id)
            assert status["pinned"] is True and status["pending"] is False
        finally:
            server1.close()
            await server1.wait_closed()

        host_key2 = asyncssh.generate_private_key("ssh-ed25519")
        server2 = await _start_ssh(
            authorized=authorized, host_key=host_key2, calls=calls
        )
        port2 = server2.sockets[0].getsockname()[1]
        try:
            _set_port(vault, entry.id, port2)
            with pytest.raises(HostKeyChangedError):
                await engine.test_connection(entry.id)
            status = await engine.host_key_status(entry.id)
            assert status["pending"] is True
            assert status["pending_fingerprint"] == host_key2.get_fingerprint()
            accepted = await engine.accept_new_host_key(entry.id)
            assert accepted["fingerprint"] == host_key2.get_fingerprint()
            again = await engine.test_connection(entry.id)
            assert again["ok"] is True
            assert again["host_key_fingerprint"] == host_key2.get_fingerprint()
        finally:
            server2.close()
            await server2.wait_closed()

    _run(scenario())
    assert any(cmd.strip() == "true" for cmd, _ in calls)
    events = vault.list_activity()
    assert "test_connection" in [e.action for e in events]
    assert "host_key_accepted" in [e.action for e in events]
    assert CANARY not in str([e.__dict__ for e in events])


def test_ssh_run_sudo_without_a_passwordless_rule_says_why(vault: Vault) -> None:
    """sudo -n fails when the server wants a password. The caller sees sudo's own words."""
    entry = _ssh_entry(vault)
    engine = SshEngine(vault)
    generated = _run(engine.generate_key(entry.id))
    authorized = asyncssh.import_public_key(generated["public_key"])
    calls: list[tuple[str, bytes]] = []

    async def scenario() -> dict[str, Any]:
        server = await _start_ssh(
            authorized=authorized,
            host_key=asyncssh.generate_private_key("ssh-ed25519"),
            calls=calls,
            sudo_refusal="sudo: a password is required\n",
        )
        try:
            _set_port(vault, entry.id, server.sockets[0].getsockname()[1])
            _update_plain(vault, entry.id, "allow_sudo", "true")
            await engine.test_connection(entry.id)
            found: dict[str, Any] = await engine.ssh_run(entry.id, "id", sudo=True)
            return found
        finally:
            server.close()
            await server.wait_closed()

    result = _run(scenario())
    assert calls[-1] == ("sudo -n id", b"")
    assert result["exit_code"] == 1
    assert result["stdout"] == ""
    assert result["stderr"] == "sudo: a password is required\n"
    assert CANARY not in str(result)
    runs = [e for e in vault.list_activity() if e.action == "ssh_run"]
    assert [e.outcome for e in runs] == ["ok"]
    assert CANARY not in str([e.__dict__ for e in vault.list_activity()])


def test_ssh_run_sudo_limits_timeout_and_redaction(vault: Vault) -> None:
    entry = _ssh_entry(vault)
    engine = SshEngine(vault)
    generated = _run(engine.generate_key(entry.id))
    authorized = asyncssh.import_public_key(generated["public_key"])
    calls: list[tuple[str, bytes]] = []

    def respond(cmd: str) -> bytes:
        return (CANARY + "|" + ("x" * 80)).encode()

    async def scenario() -> None:
        host_key = asyncssh.generate_private_key("ssh-ed25519")
        server = await _start_ssh(
            authorized=authorized, host_key=host_key, calls=calls, respond=respond
        )
        port = server.sockets[0].getsockname()[1]
        try:
            _set_port(vault, entry.id, port)
            with pytest.raises(HostKeyUnverifiedError):
                await engine.ssh_run(entry.id, "echo hello")
            assert await engine.host_key_status(entry.id) == {
                "entry": entry.name,
                "pinned": False,
                "pending": False,
            }

            await engine.test_connection(entry.id)
            result = await engine.ssh_run(entry.id, "echo hello")
            assert result["exit_code"] == 0
            assert CANARY not in result["stdout"]
            assert "[redacted]" in result["stdout"]

            with pytest.raises(SudoNotAllowedError):
                await engine.ssh_run(entry.id, "id", sudo=True)

            _update_plain(vault, entry.id, "allow_sudo", "true")
            sudo_result = await engine.ssh_run(entry.id, "id", sudo=True)
            assert CANARY not in sudo_result["stdout"]
            # An old vault can still hold a sudo_password field. It is never sent.
            assert calls[-1] == ("sudo -n id", b"")

            assert CANARY not in str(sudo_result)

            with pytest.raises(ValidationError):
                await engine.ssh_run(entry.id, "id", timeout_seconds=9999)

            SettingsService(vault).update(limits={"ssh_run_output_limit_bytes": 16})
            limited = await engine.ssh_run(entry.id, "big")
            assert limited["truncated"] is True
            assert "[output truncated]" in limited["stdout"]
            assert len(limited["stdout"]) <= 16 + len("\n[output truncated]")
        finally:
            server.close()
            await server.wait_closed()

    _run(scenario())
    events = vault.list_activity()
    assert any(e.action == "ssh_run" and e.outcome == "ok" for e in events)
    assert any(e.action == "ssh_run" and e.outcome == "denied" for e in events)
    assert CANARY not in str([e.__dict__ for e in events])


def test_ssh_run_timeout(vault: Vault) -> None:
    entry = _ssh_entry(vault)
    engine = SshEngine(vault)
    generated = _run(engine.generate_key(entry.id))
    authorized = asyncssh.import_public_key(generated["public_key"])
    calls: list[tuple[str, bytes]] = []

    async def scenario() -> None:
        host_key = asyncssh.generate_private_key("ssh-ed25519")
        server = await _start_ssh(
            authorized=authorized, host_key=host_key, calls=calls, sleep=1.0
        )
        port = server.sockets[0].getsockname()[1]
        try:
            _set_port(vault, entry.id, port)
            await engine.test_connection(entry.id)
            with pytest.raises(OperationTimeoutError):
                await engine.ssh_run(entry.id, "sleep 5", timeout_seconds=0.2)
        finally:
            server.close()
            await server.wait_closed()

    _run(scenario())


def test_basic_auth_and_encoded_query_redaction(vault: Vault) -> None:
    basic = _api_entry(
        vault,
        name="Basic Echo",
        base_url="https://api.example.test",
        extra_fields=[
            {"label": "attach_mode", "kind": "plain", "value": "basic"},
            {"label": "username", "kind": "plain", "value": "alice"},
        ],
    )
    engine = ApiCallEngine(vault)

    def basic_handler(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("authorization", "")
        return httpx.Response(
            200,
            headers={"X-Auth": auth},
            content=f"echo auth={auth}".encode(),
        )

    async def basic_scenario() -> dict[str, Any]:
        async with _mock_client(basic_handler) as client:
            return await engine.call_api(basic.id, field="token", path="/", client=client)

    result = _run(basic_scenario())
    encoded = base64.b64encode(f"alice:{CANARY}".encode()).decode()
    assert encoded not in result["body"]
    assert CANARY not in result["body"]
    assert "[redacted]" in result["body"]
    assert encoded not in str(result["headers"])
    assert CANARY not in str(result["headers"])

    special_secret = "SYNTH SECRET/+=CANARY"
    query_entry = _api_entry(
        vault,
        name="Query Echo",
        base_url="https://api.example.test",
        extra_fields=[
            {"label": "attach_mode", "kind": "plain", "value": "query"},
            {"label": "query_param_name", "kind": "plain", "value": "api_key"},
        ],
    )
    updated = vault.get_entry(query_entry.id)
    vault.update_entry(
        updated.id,
        expected_revision=updated.revision,
        fields=[{"label": "token", "kind": "secret", "value": special_secret}],
    )

    def query_handler(request: httpx.Request) -> httpx.Response:
        query_text = urlsplit(str(request.url)).query
        return httpx.Response(
            200,
            headers={"X-Query": query_text},
            content=f"echo query={query_text}".encode(),
        )

    async def query_scenario() -> dict[str, Any]:
        async with _mock_client(query_handler) as client:
            return await engine.call_api(query_entry.id, field="token", path="/", client=client)

    q_result = _run(query_scenario())
    assert special_secret not in q_result["body"]
    assert "SYNTH%20SECRET" not in q_result["body"]
    assert "SYNTH+SECRET" not in q_result["body"]
    assert "SYNTH%20SECRET" not in str(q_result["headers"])
    assert "[redacted]" in q_result["body"]


def test_ssh_host_key_pin_survives_backup_restore(tmp_path: Path, vault: Vault) -> None:
    entry = _ssh_entry(vault, name="Backup SSH")
    engine = SshEngine(vault)
    generated = _run(engine.generate_key(entry.id))
    authorized = asyncssh.import_public_key(generated["public_key"])
    calls: list[tuple[str, bytes]] = []

    async def scenario() -> None:
        hk1 = asyncssh.generate_private_key("ssh-ed25519")
        server1 = await _start_ssh(authorized=authorized, host_key=hk1, calls=calls)
        port1 = server1.sockets[0].getsockname()[1]
        try:
            _set_port(vault, entry.id, port1)
            await engine.test_connection(entry.id)
            fingerprint = hk1.get_fingerprint()
        finally:
            server1.close()
            await server1.wait_closed()

        data = vault.create_backup()
        target = tmp_path / "restored-pins.db"
        Vault.restore_backup(data, target, password="correct horse battery staple")
        restored = Vault(target)
        restored.unlock("correct horse battery staple")
        try:
            restored_engine = SshEngine(restored)
            status = await restored_engine.host_key_status(entry.id)
            assert status["pinned"] is True
            assert status["fingerprint"] == fingerprint

            hk2 = asyncssh.generate_private_key("ssh-ed25519")
            server2 = await _start_ssh(authorized=authorized, host_key=hk2, calls=calls)
            port2 = server2.sockets[0].getsockname()[1]
            try:
                _set_port(restored, entry.id, port2)
                with pytest.raises(HostKeyChangedError):
                    await restored_engine.test_connection(entry.id)
                with pytest.raises(HostKeyChangedError):
                    await restored_engine.ssh_run(entry.id, "echo hi")
            finally:
                server2.close()
                await server2.wait_closed()
        finally:
            restored.lock()

    _run(scenario())
