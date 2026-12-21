"""Exercise the shipped stdlib helper without modifying any real profile."""

from __future__ import annotations

import hashlib
import importlib.util
import os
import shutil
import ssl
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from password_hub.tls import ensure_tls

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "setup_station.py"


@pytest.fixture()
def station() -> ModuleType:
    spec = importlib.util.spec_from_file_location("station", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_cli_refuses_recorded_input(tmp_path: Path) -> None:
    result = subprocess.run(
        [sys.executable, "-I", "-S", str(SCRIPT), "pair-opencode", "--name", "approved",
         "--origin", "https://127.0.0.1:8443", "--ca", "absent", "--sha256", "bad"],
        input="synthetic", capture_output=True, text=True, cwd=tmp_path, check=False,
    )
    assert result.returncode == 1
    assert "interactive terminal required" in result.stderr
    assert "synthetic" not in result.stdout + result.stderr
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("origin", [
    "http://127.0.0.1:8443", "https://127.0.0.1", "https://127.0.0.1:8443/mcp",
    "https://user@127.0.0.1:8443", "https://127.0.0.1:8443?next", "https://8.8.8.8:8443",
    "https://0.0.0.0:8443", "https://127.0.0.1:8443#",
])
def test_wrong_origin_rejected(station: ModuleType, origin: str) -> None:
    with pytest.raises(station.SetupError):
        station.check_origin(origin)


def test_mismatch_before_http(station: ModuleType, tmp_path: Path) -> None:
    ca = ensure_tls(tmp_path).ca_cert_path
    with pytest.raises(station.SetupError, match="fingerprint mismatch"):
        station.verify("https://127.0.0.1:8443", ca, "0" * 64)
    with pytest.raises(station.SetupError, match="fingerprint mismatch"):
        station.check_curl("https://127.0.0.1:8443", ca, "0" * 64)


@pytest.mark.parametrize("response, failure", [
    ('{"status":"ok","locked":true}\n200', None),
    ('{"status":"ok","locked":false}\n302', "redirected"),
    ('{"status":"ok","locked":1}\n200', "Unexpected health"),
    ("private detail\n200", "Unexpected health"),
])
def test_curl_requires_direct_health(
    station: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
    response: str, failure: str | None,
) -> None:
    origin = "https://127.0.0.1:8443"
    monkeypatch.setattr(station, "verify", lambda *_: "verified")
    monkeypatch.setenv("CURL_CA_BUNDLE", "custom")
    calls = []

    def cli(*args: str, env: dict[str, str] | None = None) -> str:
        assert args[0] == ("curl.exe" if os.name == "nt" else "curl")
        assert args[1] == "-q" and args[-1] == origin + "/healthz"
        assert not {"--cacert", "-k", "--insecure", "-L", "--location"}.intersection(args)
        calls.append(env)
        return response

    monkeypatch.setattr(station, "run", cli)
    if failure:
        with pytest.raises(station.SetupError, match=failure) as error:
            station.check_curl(origin, tmp_path / "ca", "verified")
        assert "private detail" not in str(error.value)
    else:
        station.check_curl(origin, tmp_path / "ca", "verified")
        assert len(calls) == 2 and calls[0] is None
        assert calls[1] is not None and "CURL_CA_BUNDLE" not in calls[1]
        assert os.environ["CURL_CA_BUNDLE"] == "custom"


@pytest.mark.skipif(sys.platform != "linux" or not shutil.which("curl"), reason="Linux curl")
def test_curl_temporary_ca_cannot_mask_missing_trust(
    station: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    tls = ensure_tls(tmp_path)
    ca = tls.ca_cert_path
    assert ca is not None
    fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(ca.read_text())).hexdigest()
    paths: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            paths.append(self.path)
            body = b'{"status":"ok","locked":false}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(tls.cert_path, tls.key_path)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            origin = f"https://127.0.0.1:{server.server_port}"
            monkeypatch.setenv("CURL_CA_BUNDLE", str(ca))
            with pytest.raises(station.SetupError, match="curl cannot verify"):
                station.check_curl(origin, ca, fingerprint)
            # Pinned Python and overridden curl succeed. Default curl fails TLS.
            assert paths == ["/healthz", "/healthz"]
        finally:
            server.shutdown()
            thread.join(5)


@pytest.mark.skipif(sys.platform != "linux", reason="Linux NSS")
@pytest.mark.parametrize(
    "nickname", ["Giljo Agent Password HUB Local CA", "GiljoAI Password Hub Local CA"]
)
def test_nss_existing_nickname_never_replaced(
    station: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, nickname: str,
) -> None:
    ca = ensure_tls(tmp_path / "target").ca_cert_path
    other = ensure_tls(tmp_path / "other").ca_cert_path
    assert ca is not None and other is not None
    (tmp_path / "cert9.db").touch()
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    monkeypatch.setattr(station, "verify", lambda *_: ca.read_text())

    def cli(*args: str) -> str:
        assert "-L" in args and "-A" not in args
        return installed.read_text() if "-a" in args else nickname

    monkeypatch.setattr(station, "run", cli)
    installed = other
    with pytest.raises(station.SetupError, match="Different CA"):
        station.trust_nss(tmp_path, "https://127.0.0.1:8443", ca, "verified")
    # The same CA is accepted under either name, so a renamed hub needs no new trust.
    installed = ca
    station.trust_nss(tmp_path, "https://127.0.0.1:8443", ca, "verified")


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
@pytest.mark.parametrize("running", [True, False])
def test_pair_order_and_private_storage(
    station: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str], running: bool,
) -> None:
    token = "gph_" + "x" * 43
    saved = tmp_path / ".gph-approved" / "token"
    ca = saved.with_name("ca.crt")
    calls: list[tuple[str, ...]] = []
    setting = ""

    def cli(*args: str) -> str:
        nonlocal setting
        calls.append(args)
        if args[-1] == "--version":
            return "opencode v2.6.4"
        if args[2] in ("start", "status"):
            if args[2] == "status" and not running:
                return "stopped"
            return "http://127.0.0.1:45998"
        if args[2] == "set":
            assert saved.is_file() and ca.is_file()
            setting = args[-1]
        return setting

    def pair() -> None:
        station.pair_opencode("approved", "https://127.0.0.1:8443", ca, "verified")

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("NODE_EXTRA_CA_CERTS", raising=False)
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    for stream in (sys.stdin, sys.stdout):
        monkeypatch.setattr(stream, "isatty", lambda: True)
    monkeypatch.setattr(station, "verify", lambda *_: "verified CA")
    monkeypatch.setattr(station, "run", cli)
    monkeypatch.setattr("builtins.input", lambda _: "NO")
    with pytest.raises(station.SetupError, match="Cancelled"):
        pair()
    assert not saved.parent.exists()
    monkeypatch.setattr("builtins.input", lambda _: "YES")
    monkeypatch.setattr(station.getpass, "getpass", lambda _: "")
    with pytest.raises(station.SetupError, match="empty token"):
        pair()
    assert not saved.parent.exists()
    monkeypatch.setattr(station.getpass, "getpass", lambda _: token)
    if running:
        pair()
    else:
        with pytest.raises(station.SetupError, match="Token saved. Service setup incomplete"):
            pair()
    assert saved.stat().st_mode & 0o777 == 0o600
    assert saved.parent.stat().st_mode & 0o777 == 0o700
    assert setting == str(ca)
    assert [args[2] for args in calls[-5:]] == ["set", "get", "stop", "start", "status"]
    with pytest.raises(station.SetupError, match="existing destination"):
        pair()
    output = capsys.readouterr()
    assert token not in repr(calls) + str(output)
    assert ("Connection unverified" in output.out) == running
    assert "Ready" not in output.out


def test_doctor_stops_before_remote_engine(
    station: ModuleType, monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake(*cmd: Any) -> str:
        assert cmd[:3] == ("docker", "context", "inspect")
        return "tcp://example.invalid:1234"

    monkeypatch.setattr(station.shutil, "which", lambda _: "docker")
    monkeypatch.setattr(station, "run", fake)
    with pytest.raises(station.SetupError, match="local Docker"):
        station.doctor("example")


def test_connection_waits_for_exact_server_and_requires_search(
    station: ModuleType, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    replies = iter([
        '{"data":[]}',
        '{"data":[{"name":"other","status":{"status":"connected"}}]}',
        '{"data":[{"name":"approved","status":{"status":"connected"}}]}',
        '{"data":[{"name":"approved","status":{"status":"failed","error":"private detail"}}]}',
        '{"data":[{"name":"approved","status":{"status":"failed",'
        '"error":"unable to verify the first certificate: private detail"}}]}',
    ])
    monkeypatch.setattr(station, "run", lambda *_: next(replies))
    monkeypatch.setattr(station.time, "sleep", lambda _: None)
    station.check_opencode("approved")
    assert "search still required" in capsys.readouterr().out
    with pytest.raises(station.SetupError, match="Connection failed") as error:
        station.check_opencode("approved")
    assert "private detail" not in str(error.value)
    with pytest.raises(station.SetupError, match="service stop then opencode service start") as tls:
        station.check_opencode("approved")
    assert "private detail" not in str(tls.value)
