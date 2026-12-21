"""Interactive first-run bootstrap CLI for the loopback-only owner API.

Run inside the hub container as ``python -m password_hub.bootstrap`` from a
private TTY. The CLI talks only to the hub's loopback HTTPS bootstrap API using
certificate verification (``/data/tls/ca.crt`` by default), prompts for the
owner password twice without echoing it, requires offline storage confirmation,
prints the recovery key once directly to the owner TTY, and never logs secrets.
"""

from __future__ import annotations

import contextlib
import getpass as _getpass
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, TextIO

from .errors import DatabaseMissingError, RestoreUnfinishedError

DEFAULT_BASE_URL = "https://127.0.0.1:8443"
DEFAULT_DB_PATH = Path("/data/vault.db")
DEFAULT_TIMEOUT_SECONDS = 30.0
MAX_RESPONSE_BYTES = 64 * 1024
STATUS_PATH = "/api/v1/bootstrap/status"
BOOTSTRAP_PATH = "/api/v1/bootstrap"
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1"})
BLOCKED_MESSAGES = {
    "RESTORE_UNFINISHED": RestoreUnfinishedError().message,
    "DATABASE_MISSING": DatabaseMissingError().message,
}
SAFE_CODE_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")

GetpassFn = Callable[[str], str]


class BootstrapError(Exception):
    """Safe error whose message never contains secrets."""


class BootstrapApi(Protocol):
    """Bootstrap client surface used by the CLI (real client or test double)."""

    def status(self) -> dict[str, Any]: ...

    def submit(self, password: str, *, confirm_recovery_key_stored: bool) -> dict[str, Any]: ...


@dataclass(frozen=True)
class BootstrapConfig:
    base_url: str
    ca_file: Path


def validate_base_url(url: str) -> str:
    """Return a normalized loopback HTTPS base URL or raise BootstrapError."""
    if not isinstance(url, str) or not url or url.strip() != url:
        raise BootstrapError("Bootstrap URL must be a non-empty loopback HTTPS URL.")
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https":
        raise BootstrapError("Bootstrap URL must use HTTPS.")
    if parts.username is not None or parts.password is not None:
        raise BootstrapError("Bootstrap URL must not include credentials.")
    if parts.query or parts.fragment:
        raise BootstrapError("Bootstrap URL must not include a query or fragment.")
    if parts.path not in ("", "/"):
        raise BootstrapError("Bootstrap URL must point at the hub root.")
    try:
        port = parts.port
    except ValueError:
        raise BootstrapError("Bootstrap URL has an invalid port.") from None
    host = (parts.hostname or "").lower()
    if host not in LOOPBACK_HOSTS:
        raise BootstrapError("Bootstrap URL must target a loopback address.")
    if port is not None and not (1 <= port <= 65535):
        raise BootstrapError("Bootstrap URL has an invalid port.")
    host_part = f"[{host}]" if ":" in host else host
    if port is not None:
        return f"https://{host_part}:{port}"
    return f"https://{host_part}"


def config_from_env(environ: Mapping[str, str] | None = None) -> BootstrapConfig:
    """Resolve bootstrap URL and CA path from the container environment."""
    env = os.environ if environ is None else environ
    db_path = Path(env.get("GPH_DB_PATH") or str(DEFAULT_DB_PATH))
    ca_override = env.get("GPH_TLS_CA_PATH", "").strip()
    ca_file = Path(ca_override) if ca_override else db_path.parent / "tls" / "ca.crt"
    raw_url = (env.get("GPH_BOOTSTRAP_URL") or DEFAULT_BASE_URL).strip()
    return BootstrapConfig(base_url=validate_base_url(raw_url), ca_file=ca_file)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        del req, fp, code, msg, headers, newurl
        return None


class BootstrapClient:
    """Minimal verified-HTTPS client for the loopback bootstrap endpoints."""

    def __init__(
        self,
        *,
        base_url: str,
        ca_file: Path,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
    ) -> None:
        self.base_url = validate_base_url(base_url)
        self.ca_file = Path(ca_file)
        self.timeout = timeout

    def _ssl_context(self) -> ssl.SSLContext:
        if not self.ca_file.is_file():
            raise BootstrapError("CA certificate file is missing or unreadable.")
        try:
            context = ssl.create_default_context(cafile=str(self.ca_file))
        except (OSError, ssl.SSLError):
            raise BootstrapError("CA certificate file could not be loaded.") from None
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        return context

    def _opener(self) -> urllib.request.OpenerDirector:
        return urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=self._ssl_context()),
            _NoRedirectHandler(),
        )

    @staticmethod
    def _safe_error_code(exc: urllib.error.HTTPError) -> str | None:
        try:
            raw = exc.read(MAX_RESPONSE_BYTES + 1)
        except Exception:
            return None
        finally:
            with contextlib.suppress(Exception):
                exc.close()
        if len(raw) > MAX_RESPONSE_BYTES:
            return None
        try:
            payload = json.loads(raw.decode("utf-8"))
        except Exception:
            return None
        if not isinstance(payload, dict):
            return None
        error = payload.get("error")
        if not isinstance(error, dict):
            return None
        code = error.get("code")
        if isinstance(code, str) and SAFE_CODE_RE.fullmatch(code):
            return code
        return None

    def _request(
        self, method: str, path: str, payload: dict[str, Any] | None
    ) -> dict[str, Any]:
        url = f"{self.base_url}{path}"
        data: bytes | None = None
        headers = {
            "Accept": "application/json",
            "Cache-Control": "no-store",
            "User-Agent": "password-hub-bootstrap",
        }
        if payload is not None:
            data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self._opener().open(request, timeout=self.timeout) as response:
                raw = response.read(MAX_RESPONSE_BYTES + 1)
                status = getattr(response, "status", None) or response.getcode()
        except urllib.error.HTTPError as exc:
            code = self._safe_error_code(exc)
            messages = {
                "ALREADY_CONFIGURED": "Hub is already configured; first-run bootstrap refused.",
                "FORBIDDEN": "Bootstrap is only allowed from loopback.",
                "VALIDATION_ERROR": "Bootstrap request was rejected as invalid.",
                "RATE_LIMITED": "Too many attempts; wait and try again.",
                **BLOCKED_MESSAGES,
            }
            if code in messages:
                raise BootstrapError(messages[code]) from None
            if code is not None:
                raise BootstrapError(f"Bootstrap API rejected the request ({code}).") from None
            raise BootstrapError("Bootstrap API rejected the request.") from None
        except urllib.error.URLError as exc:
            reason = exc.reason
            if isinstance(reason, ssl.SSLCertVerificationError):
                raise BootstrapError("TLS certificate verification failed.") from None
            if isinstance(reason, ssl.SSLError):
                raise BootstrapError("TLS negotiation failed.") from None
            if isinstance(reason, TimeoutError):
                raise BootstrapError("Request timed out.") from None
            if isinstance(reason, ConnectionRefusedError):
                raise BootstrapError("Connection to the loopback hub was refused.") from None
            raise BootstrapError("Could not reach the loopback bootstrap API.") from None
        except ssl.SSLCertVerificationError:
            raise BootstrapError("TLS certificate verification failed.") from None
        except ssl.SSLError:
            raise BootstrapError("TLS negotiation failed.") from None
        except TimeoutError:
            raise BootstrapError("Request timed out.") from None
        except OSError:
            raise BootstrapError("Could not reach the loopback bootstrap API.") from None
        if len(raw) > MAX_RESPONSE_BYTES:
            raise BootstrapError("Bootstrap API response was too large.")
        if status not in (200, 201):
            raise BootstrapError("Bootstrap API returned an unexpected status.")
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except Exception:
            raise BootstrapError("Bootstrap API returned an invalid response.") from None
        if not isinstance(parsed, dict):
            raise BootstrapError("Bootstrap API returned an invalid response.")
        return parsed

    def status(self) -> dict[str, Any]:
        """Return bootstrap status; never follows redirects or disables TLS checks."""
        payload = self._request("GET", STATUS_PATH, None)
        configured = payload.get("configured")
        allowed = payload.get("bootstrap_allowed")
        if not isinstance(configured, bool) or not isinstance(allowed, bool):
            raise BootstrapError("Bootstrap API returned an unexpected status response.")
        return payload

    def submit(self, password: str, *, confirm_recovery_key_stored: bool) -> dict[str, Any]:
        """Submit first-run bootstrap and return the one-time recovery-key response."""
        if not password:
            raise BootstrapError("Owner password must not be empty.")
        payload = self._request(
            "POST",
            BOOTSTRAP_PATH,
            {
                "password": password,
                "confirm_recovery_key_stored": confirm_recovery_key_stored,
            },
        )
        configured = payload.get("configured")
        recovery_key = payload.get("recovery_key")
        shown_once = payload.get("recovery_key_shown_once")
        if (
            configured is not True
            or not isinstance(recovery_key, str)
            or not recovery_key.strip()
            or shown_once is not True
        ):
            raise BootstrapError("Bootstrap API returned an incomplete response.")
        return payload


def prompt_secret(prompt: str, *, getpass_fn: GetpassFn | None = None) -> str:
    """Read a secret from the TTY without echo, converting interruption to a safe error."""
    reader = getpass_fn or _getpass.getpass
    try:
        return reader(prompt)
    except (EOFError, KeyboardInterrupt):
        raise BootstrapError("Input cancelled.") from None


def _is_tty(stream: TextIO) -> bool:
    checker = getattr(stream, "isatty", None)
    if not callable(checker):
        return False
    try:
        return bool(checker())
    except Exception:
        return False


def _write(stream: TextIO, text: str) -> None:
    stream.write(text)
    stream.flush()


def _read_confirmation(stdin: TextIO, stdout: TextIO, prompt: str) -> str:
    _write(stdout, prompt)
    line = stdin.readline()
    if line == "":
        raise BootstrapError("Input ended before confirmation.")
    return line.strip()


def _run(
    client: BootstrapApi,
    *,
    stdin: TextIO,
    stdout: TextIO,
    getpass_fn: GetpassFn | None,
) -> None:
    status = client.status()
    blocked_by = status.get("blocked_by")
    if blocked_by in BLOCKED_MESSAGES:
        raise BootstrapError(BLOCKED_MESSAGES[blocked_by])
    if status.get("configured") is True:
        raise BootstrapError("Hub is already configured; first-run bootstrap refused.")
    if status.get("bootstrap_allowed") is not True:
        raise BootstrapError("First-run bootstrap is only allowed from loopback.")

    password = prompt_secret("Owner password: ", getpass_fn=getpass_fn)
    if not password:
        raise BootstrapError("Owner password must not be empty.")
    confirmation = prompt_secret("Confirm owner password: ", getpass_fn=getpass_fn)
    if password != confirmation:
        raise BootstrapError("Owner passwords do not match.")

    answer = _read_confirmation(
        stdin,
        stdout,
        "The recovery key will be shown once on this TTY and never logged.\n"
        "Type YES to confirm you will store it offline before continuing: ",
    )
    if answer.lower() != "yes":
        raise BootstrapError("Offline storage confirmation was not given; bootstrap cancelled.")

    result = client.submit(password, confirm_recovery_key_stored=True)
    recovery_key = result["recovery_key"]
    assert isinstance(recovery_key, str)

    _write(
        stdout,
        "\nHub configured. Recovery key (shown once directly on this TTY):\n"
        f"{recovery_key}\n"
        "Store this recovery key offline now; it cannot be shown again.\n",
    )
    acknowledgment = _read_confirmation(
        stdin, stdout, "Type STORED after the recovery key is stored offline: "
    )
    if acknowledgment.lower() != "stored":
        raise BootstrapError(
            "The recovery key was not acknowledged as stored offline. It will not be shown again."
        )
    _write(stdout, "Bootstrap complete. The hub is configured and unlocked.\n")


def main(
    argv: Sequence[str] | None = None,
    *,
    client: BootstrapApi | None = None,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    getpass_fn: GetpassFn | None = None,
    environ: Mapping[str, str] | None = None,
) -> int:
    """CLI entry point returning 0 on acknowledged completion, 1 on refusal/error."""
    in_stream = sys.stdin if stdin is None else stdin
    out_stream = sys.stdout if stdout is None else stdout
    err_stream = sys.stderr if stderr is None else stderr
    try:
        if not (_is_tty(in_stream) and _is_tty(out_stream)):
            raise BootstrapError("First-run bootstrap requires an interactive TTY.")
        args = list(sys.argv[1:] if argv is None else argv)
        if args:
            raise BootstrapError("Unexpected arguments; this command takes no options.")
        config = config_from_env(environ)
        active_client = client
        if active_client is None:
            active_client = BootstrapClient(
                base_url=config.base_url, ca_file=config.ca_file
            )
        _run(active_client, stdin=in_stream, stdout=out_stream, getpass_fn=getpass_fn)
        return 0
    except BootstrapError as exc:
        _write(err_stream, f"bootstrap: {exc}\n")
        return 1
    except KeyboardInterrupt:
        _write(err_stream, "bootstrap: cancelled.\n")
        return 1
    except Exception:
        _write(err_stream, "bootstrap: unexpected failure; no sensitive detail is shown.\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
