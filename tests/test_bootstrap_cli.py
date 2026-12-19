from __future__ import annotations

import io
import json
import logging
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, cast

import pytest

from password_hub import bootstrap
from password_hub.tls import ensure_tls

PASSWORD = "synthetic bootstrap owner password 42"
RECOVERY_KEY = "SYNTH-RECOVERY-KEY-9F8E-7D6C-5B4A-0011"
CANARY = "SYNTH_BOOTSTRAP_CANARY_NEVER_LOG_THIS_5a4b3c2d"


class FakeTty(io.StringIO):
    def __init__(self, *, tty: bool = True) -> None:
        super().__init__()
        self._tty = tty

    def isatty(self) -> bool:
        return self._tty


class FakeClient:
    def __init__(
        self,
        *,
        status: dict[str, Any] | None = None,
        error: Exception | None = None,
        result: dict[str, Any] | None = None,
    ) -> None:
        self.status_response = status or {
            "configured": False,
            "locked": True,
            "bootstrap_allowed": True,
        }
        self.error = error
        self.result = result or {
            "configured": True,
            "recovery_key": RECOVERY_KEY,
            "recovery_key_shown_once": True,
            "locked": False,
        }
        self.status_calls = 0
        self.submit_calls: list[tuple[str, bool]] = []

    def status(self) -> dict[str, Any]:
        self.status_calls += 1
        if self.error is not None:
            raise self.error
        return self.status_response

    def submit(self, password: str, *, confirm_recovery_key_stored: bool) -> dict[str, Any]:
        self.submit_calls.append((password, confirm_recovery_key_stored))
        if self.error is not None:
            raise self.error
        return self.result


def run_cli(
    client: FakeClient | None = None,
    *,
    responses: list[str] | None = None,
    tty_in: bool = True,
    tty_out: bool = True,
    tty_err: bool = True,
) -> tuple[int, str, str, FakeClient, list[str]]:
    stdin = FakeTty(tty=tty_in)
    stdin.write("".join(f"{line}\n" for line in (responses or [])))
    stdin.seek(0)
    stdout = FakeTty(tty=tty_out)
    stderr = FakeTty(tty=tty_err)
    secrets = iter([PASSWORD, PASSWORD])
    prompts: list[str] = []

    def fake_getpass(prompt: str = "Password: ", stream: Any = None) -> str:
        del stream
        prompts.append(prompt)
        return next(secrets, "")

    fake = client or FakeClient()
    code = bootstrap.main(
        [],
        client=fake,
        stdin=stdin,
        stdout=stdout,
        stderr=stderr,
        getpass_fn=fake_getpass,
    )
    return code, stdout.getvalue(), stderr.getvalue(), fake, prompts


def test_non_tty_refused_before_network_or_password_prompt() -> None:
    for tty_in, tty_out in ((False, True), (True, False), (False, False)):
        client = FakeClient()
        code, stdout, stderr, _, prompts = run_cli(client, tty_in=tty_in, tty_out=tty_out)
        assert code != 0
        assert client.status_calls == 0
        assert client.submit_calls == []
        assert prompts == []
        assert stdout == ""
        assert "TTY" in stderr


def test_password_confirmation_mismatch_refused_without_post() -> None:
    stdin = FakeTty()
    stdin.write("YES\n")
    stdin.seek(0)
    stdout = FakeTty()
    stderr = FakeTty()
    client = FakeClient()
    values = iter([PASSWORD, PASSWORD + "-different"])

    def fake_getpass(prompt: str = "", stream: Any = None) -> str:
        del prompt, stream
        return next(values)

    code = bootstrap.main(
        [], client=client, stdin=stdin, stdout=stdout, stderr=stderr, getpass_fn=fake_getpass
    )
    assert code != 0
    assert client.status_calls == 1
    assert client.submit_calls == []
    assert PASSWORD not in stderr.getvalue()
    assert PASSWORD + "-different" not in stderr.getvalue()
    assert "match" in stderr.getvalue().lower()


def test_empty_password_refused() -> None:
    stdin = FakeTty()
    stdin.write("YES\n")
    stdin.seek(0)
    stdout = FakeTty()
    stderr = FakeTty()
    client = FakeClient()

    def empty_getpass(prompt: str = "", stream: Any = None) -> str:
        del prompt, stream
        return ""

    code = bootstrap.main(
        [],
        client=client,
        stdin=stdin,
        stdout=stdout,
        stderr=stderr,
        getpass_fn=empty_getpass,
    )
    assert code != 0
    assert client.submit_calls == []
    assert "empty" in stderr.getvalue().lower()


def test_already_configured_refused_before_asking_password() -> None:
    client = FakeClient(
        status={"configured": True, "locked": True, "bootstrap_allowed": False}
    )
    code, stdout, stderr, fake, prompts = run_cli(client)
    assert code != 0
    assert prompts == []
    assert fake.submit_calls == []
    assert "already configured" in stderr.lower()
    assert stdout == ""


def test_bootstrap_not_allowed_refused() -> None:
    client = FakeClient(
        status={"configured": False, "locked": True, "bootstrap_allowed": False}
    )
    code, stdout, stderr, fake, prompts = run_cli(client)
    assert code != 0
    assert prompts == []
    assert fake.submit_calls == []
    assert "loopback" in stderr.lower()
    assert stdout == ""


def test_pre_confirmation_required_before_post() -> None:
    client = FakeClient()
    code, stdout, stderr, fake, prompts = run_cli(client, responses=["no"])
    assert code != 0
    assert len(prompts) == 2
    assert fake.submit_calls == []
    assert "offline" in stderr.lower()
    assert RECOVERY_KEY not in stdout


def test_success_shows_recovery_key_once_and_requires_post_acknowledgment() -> None:
    logging_records: list[str] = []

    class Capture(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            logging_records.append(self.format(record))

    handler = Capture()
    root = logging.getLogger()
    root.addHandler(handler)
    previous_level = root.level
    root.setLevel(logging.DEBUG)
    try:
        client = FakeClient()
        code, stdout, stderr, fake, prompts = run_cli(
            client, responses=["yes", "stored"]
        )
    finally:
        root.removeHandler(handler)
        root.setLevel(previous_level)

    assert code == 0
    assert len(prompts) == 2
    assert fake.submit_calls == [(PASSWORD, True)]
    assert stdout.count(RECOVERY_KEY) == 1
    assert PASSWORD not in stdout
    assert PASSWORD not in stderr
    assert RECOVERY_KEY not in stderr
    assert "configured" in stdout.lower()
    assert "offline" in stdout.lower()
    assert all(PASSWORD not in line and RECOVERY_KEY not in line for line in logging_records)


def test_missing_post_acknowledgment_returns_failure_but_key_shown_once() -> None:
    client = FakeClient()
    code, stdout, stderr, fake, prompts = run_cli(client, responses=["yes", "no"])
    assert code != 0
    assert len(prompts) == 2
    assert len(fake.submit_calls) == 1
    assert stdout.count(RECOVERY_KEY) == 1
    assert "store" in stderr.lower()
    assert RECOVERY_KEY not in stderr


def test_sanitized_client_errors_do_not_echo_secrets() -> None:
    class LeakyClient(FakeClient):
        def submit(self, password: str, *, confirm_recovery_key_stored: bool) -> dict[str, Any]:
            del password, confirm_recovery_key_stored
            raise RuntimeError(
                f"upstream echoed password {PASSWORD} recovery {RECOVERY_KEY} canary {CANARY}"
            )

    client = LeakyClient()
    code, stdout, stderr, _, _ = run_cli(client, responses=["yes", "stored"])
    assert code != 0
    assert PASSWORD not in stderr
    assert RECOVERY_KEY not in stderr
    assert CANARY not in stderr
    assert RECOVERY_KEY not in stdout
    assert "Traceback" not in stderr


def test_url_validation_accepts_loopback_https_only() -> None:
    assert bootstrap.validate_base_url("https://127.0.0.1:8443") == "https://127.0.0.1:8443"
    assert bootstrap.validate_base_url("https://127.0.0.1:8443/") == "https://127.0.0.1:8443"
    assert bootstrap.validate_base_url("https://[::1]:8443") == "https://[::1]:8443"
    for bad in (
        "http://127.0.0.1:8443",
        "https://192.168.1.2:8443",
        "https://example.test:8443",
        "https://user:pass@127.0.0.1:8443",
        "https://127.0.0.1:8443/prefix",
        "https://127.0.0.1:8443/?x=1",
        "https://127.0.0.1:8443/#fragment",
    ):
        with pytest.raises(bootstrap.BootstrapError):
            bootstrap.validate_base_url(bad)


def test_config_derives_ca_from_db_path_and_env_override() -> None:
    cfg = bootstrap.config_from_env({"GPH_DB_PATH": "/data/vault.db"})
    assert cfg.ca_file == Path("/data/tls/ca.crt")
    assert cfg.base_url == "https://127.0.0.1:8443"

    cfg = bootstrap.config_from_env(
        {
            "GPH_DB_PATH": "/srv/data/vault.db",
            "GPH_TLS_CA_PATH": "/etc/gph/ca.crt",
            "GPH_BOOTSTRAP_URL": "https://127.0.0.1:9443",
        }
    )
    assert cfg.ca_file == Path("/etc/gph/ca.crt")
    assert cfg.base_url == "https://127.0.0.1:9443"


def test_real_verified_tls_flow_and_untrusted_ca_refused(tmp_path: Path) -> None:
    tls = ensure_tls(tmp_path, hostname="127.0.0.1")
    assert tls.ca_cert_path is not None
    requests_seen: list[dict[str, Any]] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            del format, args

        def _send(self, status: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            requests_seen.append({"method": "GET", "path": self.path})
            if self.path == "/api/v1/bootstrap/status":
                self._send(
                    200,
                    {"configured": False, "locked": True, "bootstrap_allowed": True},
                )
            else:
                self._send(404, {"error": {"code": "NOT_FOUND", "message": "nope"}})

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            payload = json.loads(raw.decode())
            requests_seen.append(
                {"method": "POST", "path": self.path, "payload": payload}
            )
            if self.path == "/api/v1/bootstrap" and payload.get("password") == PASSWORD:
                self._send(
                    201,
                    {
                        "configured": True,
                        "recovery_key": RECOVERY_KEY,
                        "recovery_key_shown_once": True,
                        "locked": False,
                    },
                )
            else:
                self._send(400, {"error": {"code": "VALIDATION_ERROR", "message": "bad"}})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(tls.cert_path), str(tls.key_path))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        stdout = FakeTty()
        stderr = FakeTty()
        stdin = FakeTty()
        stdin.write("yes\nstored\n")
        stdin.seek(0)
        values = iter([PASSWORD, PASSWORD])
        good_client = bootstrap.BootstrapClient(
            base_url=f"https://127.0.0.1:{port}",
            ca_file=tls.ca_cert_path,
        )
        def good_getpass(prompt: str = "", stream: Any = None) -> str:
            del prompt, stream
            return next(values)

        code = bootstrap.main(
            [],
            client=good_client,
            stdin=stdin,
            stdout=stdout,
            stderr=stderr,
            getpass_fn=good_getpass,
        )
        assert code == 0, stderr.getvalue()
        assert stdout.getvalue().count(RECOVERY_KEY) == 1
        assert requests_seen[0] == {"method": "GET", "path": "/api/v1/bootstrap/status"}
        assert requests_seen[1]["method"] == "POST"
        assert requests_seen[1]["path"] == "/api/v1/bootstrap"
        assert requests_seen[1]["payload"] == {
            "password": PASSWORD,
            "confirm_recovery_key_stored": True,
        }

        # A CA that did not sign the server certificate must be refused.
        other = ensure_tls(tmp_path / "other", hostname="127.0.0.1")
        assert other.ca_cert_path is not None
        bad_client = bootstrap.BootstrapClient(
            base_url=f"https://127.0.0.1:{port}",
            ca_file=other.ca_cert_path,
        )
        with pytest.raises(bootstrap.BootstrapError) as excinfo:
            bad_client.status()
        assert "TLS" in str(excinfo.value) or "certificate" in str(excinfo.value).lower()
        assert CANARY not in str(excinfo.value)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_echoed_error_body_not_exposed() -> None:
    import urllib.error

    from password_hub import bootstrap as b

    class FakeOpener:
        def open(self, request: Any, timeout: float = 0) -> Any:
            del request, timeout
            raise urllib.error.HTTPError(
                "https://127.0.0.1:8443/api/v1/bootstrap",
                400,
                f"echo {PASSWORD} {RECOVERY_KEY}",
                {},  # type: ignore[arg-type]
                io.BytesIO(
                    json.dumps(
                        {
                            "error": {
                                "code": "VALIDATION_ERROR",
                                "message": f"echo {PASSWORD}",
                            }
                        }
                    ).encode()
                ),
            )

    class ErrorBodyClient(b.BootstrapClient):
        def _opener(self) -> Any:
            return cast(Any, FakeOpener())

    client = ErrorBodyClient(
        base_url="https://127.0.0.1:8443", ca_file=Path("/tmp/unused-ca.crt")
    )
    with pytest.raises(b.BootstrapError) as excinfo:
        client.submit(PASSWORD, confirm_recovery_key_stored=True)
    text = str(excinfo.value)
    assert PASSWORD not in text
    assert RECOVERY_KEY not in text
    assert "rejected" in text.lower()


def test_entrypoint_module_invocation_works() -> None:
    import os
    import subprocess
    import sys

    root = Path(__file__).resolve().parents[1]
    env = dict(os.environ)
    env["PYTHONPATH"] = str(root / "src")
    proc = subprocess.run(
        [sys.executable, "-m", "password_hub.bootstrap"],
        input="",
        capture_output=True,
        text=True,
        timeout=15,
        env=env,
        cwd=root,
    )
    assert proc.returncode != 0
    assert "TTY" in proc.stderr
    assert "Traceback" not in proc.stderr
    assert proc.stdout == ""


def test_prompt_secret_uses_hidden_getpass() -> None:
    calls: list[str] = []

    def fake_getpass(prompt: str = "", stream: Any = None) -> str:
        del stream
        calls.append(prompt)
        return "hidden-value"

    value = bootstrap.prompt_secret("Owner password: ", getpass_fn=fake_getpass)
    assert value == "hidden-value"
    assert calls == ["Owner password: "]

