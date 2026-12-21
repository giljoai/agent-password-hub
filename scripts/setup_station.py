"""Giljo Agent Password HUB installation checks. Standard library only; no Docker SDK or pip."""

from __future__ import annotations

import argparse
import getpass
import hashlib
import http.client
import ipaddress
import json
import os
import platform
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
import warnings
from pathlib import Path
from urllib.parse import quote, urlsplit

# Browsers set up before the product was renamed keep their CA under this name.
LEGACY_CA_NICKNAME = "GiljoAI Password Hub Local CA"


class SetupError(Exception):
    """A message safe for the install report."""


def run(*args: str, stdin: str | None = None, env: dict[str, str] | None = None) -> str:
    try:
        result = subprocess.run(args, input=stdin, env=env, capture_output=True, text=True,
                                timeout=25, check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise SetupError(f"{args[0]} unavailable or timed out") from None
    if result.returncode:
        if args[0] in ("curl", "curl.exe") and result.returncode in (60, 77):
            raise SetupError("curl cannot verify the hub. Check its CA store and existing "
                             "CA overrides. Install the verified CA only with approval.")
        if args[0] == "docker" and "permission denied" in result.stderr.lower():
            raise SetupError("Docker access denied. Use an approved local Docker session; "
                             "never change socket permissions.")
        raise SetupError(f"{args[0]} {args[1]} failed. Check installation and service state.")
    return result.stdout.strip()


def doctor(context: str) -> None:
    print(platform.system(), platform.release(), platform.machine(),
          "Python", platform.python_version())
    if not shutil.which("docker"):
        raise SetupError("Docker CLI missing")
    docker = ("docker", "--context", context)
    endpoint = run("docker", "context", "inspect", context,
                   "--format", "{{.Endpoints.docker.Host}}")
    if not endpoint.startswith(("unix:///", "npipe:////./pipe/")):
        raise SetupError("Expected a local Docker context")
    version = run(*docker, "compose", "version", "--short").lstrip("v")
    if not re.match(r"^\d+\.", version) or int(version.split(".")[0]) < 2:
        raise SetupError("Install the Compose v2 plugin or newer")
    engine = run(*docker, "info", "--format", "{{.OSType}} {{.ServerVersion}}")
    if not engine.startswith("linux "):
        raise SetupError("Select Linux containers before continuing")
    print(f"Docker {engine}; Compose {version}; context {context}; engine access OK")


def local_address(address: str) -> bool:
    ip = ipaddress.ip_address(address)
    return ip.is_loopback or any(ip in ipaddress.ip_network(net) for net in (
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7",
    ))


def check_origin(origin: str) -> tuple[str, int]:
    if not origin.isascii() or any(c.isspace() or c in "?#" for c in origin):
        raise SetupError("Invalid HTTPS origin")
    url = urlsplit(origin)
    if (url.scheme != "https" or not url.hostname or not url.port or url.username is not None
            or url.path or url.query or url.fragment or "%" in url.netloc):
        raise SetupError("Supply the approved HTTPS origin including port, without a path")
    if not re.fullmatch(r"[a-zA-Z0-9:][a-zA-Z0-9.:-]*", url.hostname):
        raise SetupError("Invalid certificate hostname")
    addresses = socket.getaddrinfo(url.hostname, url.port, type=socket.SOCK_STREAM)
    if not addresses or not all(local_address(str(item[4][0])) for item in addresses):
        raise SetupError("Use a loopback or private LAN address")
    return url.hostname, url.port


def validate_health(body: str | bytes) -> bool:
    try:
        health = json.loads(body)
    except ValueError:
        raise SetupError("Unexpected health response") from None
    if (not isinstance(health, dict) or health.get("status") != "ok"
            or type(health.get("locked")) is not bool):
        raise SetupError("Unexpected health response")
    return bool(health["locked"])


def verify(origin: str, ca: Path, expected: str) -> str:
    host, port = check_origin(origin)
    pem = ca.read_text(encoding="ascii").strip()
    if not re.fullmatch(
        r"-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----", pem
    ):
        raise SetupError("Expected one CA certificate")
    der = ssl.PEM_cert_to_DER_cert(pem)
    digest = hashlib.sha256(der).hexdigest()
    if digest != expected.lower().replace(":", ""):
        raise SetupError("CA fingerprint mismatch. No request sent.")
    context = ssl.create_default_context(cadata=der)
    for attempt in range(15):
        conn = http.client.HTTPSConnection(host, port, context=context, timeout=3)
        try:
            conn.request("GET", "/healthz")
            response = conn.getresponse()
            if response.status != 200:
                raise SetupError("Health check refused or redirected")
            locked = validate_health(response.read(4096))
            print(f"Verified {origin}; locked={locked}; CA SHA256 {digest}")
            return pem
        except ssl.SSLCertVerificationError:
            raise SetupError("TLS identity or certificate chain mismatch") from None
        except (OSError, http.client.HTTPException):
            if attempt == 14:
                raise SetupError("Verified HTTPS unavailable after startup wait") from None
            time.sleep(1)
        finally:
            conn.close()
    raise SetupError("Health check failed")


def check_curl(origin: str, ca: Path, fingerprint: str) -> None:
    """Check the shell's curl independently of the pinned Python TLS connection."""
    verify(origin, ca, fingerprint)
    # Ignore curlrc (it could disable verification or add requests). Never pass
    # the pinned CA to curl: that would mask a missing trust anchor.
    command = ("curl.exe" if os.name == "nt" else "curl", "-q", "--noproxy", "*",
               "--proto", "=https", "--max-time", "10", "--max-filesize", "4096",
               "-fsS", "--write-out", "\n%{http_code}", origin + "/healthz")

    def probe(env: dict[str, str] | None = None) -> None:
        body, _, code = run(*command, env=env).rpartition("\n")
        if code != "200":
            raise SetupError("curl health check refused or redirected")
        validate_health(body)

    probe()
    overrides = ("CURL_CA_BUNDLE", "SSL_CERT_FILE", "SSL_CERT_DIR")
    if any(key in os.environ for key in overrides):
        # A temporary export must not turn a broken default into a pass.
        probe({key: value for key, value in os.environ.items() if key not in overrides})
    print("curl verified /healthz with default certificate trust.")


def trust_nss(database: Path, origin: str, ca: Path, fingerprint: str) -> None:
    """Import only a pinned, live-verified CA into an approved Linux user database."""
    if platform.system() != "Linux" or os.geteuid() == 0:
        raise SetupError("Run as the Linux browser user")
    db = database / "cert9.db"
    if (not database.is_absolute() or not db.is_file() or db.is_symlink()
            or database.resolve() != database or db.stat().st_uid != os.getuid()):
        raise SetupError("Expected an existing browser NSS database owned by this account")
    pem = verify(origin, ca, fingerprint)
    nickname = "Giljo Agent Password HUB Local CA"
    command = ("certutil", "-d", "sql:" + str(database))
    installed = run(*command, "-L")
    if nickname not in installed and LEGACY_CA_NICKNAME in installed:
        nickname = LEGACY_CA_NICKNAME
    if nickname not in installed:
        run(*command, "-A", "-t", "C,,", "-n", nickname, "-a", stdin=pem + "\n")
    saved = run(*command, "-L", "-n", nickname, "-a")
    if ssl.PEM_cert_to_DER_cert(saved) != ssl.PEM_cert_to_DER_cert(pem):
        raise SetupError("Different CA under this nickname. Preserve existing trust.")
    print("Verified browser CA. Reopen the browser and check /help without warnings.")


def private_directory(path: Path) -> None:
    # A new directory is mandatory. Never reuse a link or an old token.
    path.mkdir(mode=0o700, exist_ok=False)
    if os.name == "nt":
        sid = run("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                  "[Security.Principal.WindowsIdentity]::GetCurrent().User.Value")
        if not re.fullmatch(r"S-1-[0-9-]+", sid):
            raise SetupError("Could not identify Windows account")
        run("icacls.exe", str(path), "/inheritance:r", "/grant:r", f"*{sid}:(OI)(CI)F")
    elif path.stat().st_mode & 0o077 or path.stat().st_uid != os.getuid():
        raise SetupError("Storage must be private to your account")


def save_token(directory: Path, token: str) -> None:
    if not re.fullmatch(r"gph_[A-Za-z0-9_-]{43}", token):
        raise SetupError("Invalid or empty token. Nothing saved.")
    dest = directory / "token"
    fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="ascii") as output:
            output.write(token)
    except BaseException:
        dest.unlink(missing_ok=True)
        raise


def check_opencode(name: str) -> None:
    """Read connection status in the current location; never expose raw service errors."""
    location = quote(str(Path.cwd()), safe="")
    for attempt in range(15):
        reply = json.loads(run("opencode", "api", "get",
                               f"/api/mcp?location%5Bdirectory%5D={location}"))
        if not isinstance(reply, dict) or not isinstance(reply.get("data"), list):
            raise SetupError("Unsupported OpenCode status format")
        servers = [s for s in reply["data"] if isinstance(s, dict) and s.get("name") == name]
        if len(servers) > 1:
            raise SetupError("Ambiguous server name")
        if servers:
            status = servers[0].get("status")
            if not isinstance(status, dict):
                raise SetupError("Unsupported OpenCode server status")
            if status.get("status") == "connected":
                print("Connected. Native authenticated search still required.")
                return
            if status.get("status") == "failed" and "certificate" in str(status).lower():
                raise SetupError("OpenCode certificate verification failed. Recheck the "
                                 "approved CA and hostname. Once safe, run opencode service "
                                 "stop then opencode service start outside this session "
                                 "and repeat the connection check.")
            if status.get("status") in {"failed", "disabled", "needs_auth"}:
                raise SetupError("Connection failed. Check the approved profile, TLS and access.")
        if attempt < 14:
            time.sleep(1)
    raise SetupError("Named server did not connect in this location")


def pair_opencode(name: str, origin: str, ca: Path, fingerprint: str) -> None:
    """Prepare the shared service in an independent private terminal before config reload."""
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise SetupError("Private interactive terminal required")
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        raise SetupError("Run as the harness user without sudo")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,62}", name):
        raise SetupError("Choose a unique alphanumeric server name with hyphens or underscores")
    pem = verify(origin, ca, fingerprint)
    directory = Path.home() / f".gph-{name}"
    if any(c in str(directory) for c in "{}\r\n") or directory.exists():
        raise SetupError("Unsafe or existing destination. Preserve existing credentials.")
    service = ("opencode", "service")
    setting = ("env", "NODE_EXTRA_CA_CERTS")
    if not re.match(r"^(?:opencode )?v?2\.", run("opencode", "--version")):
        raise SetupError("Expected OpenCode V2")
    if run(*service, "get", *setting) or os.environ.get("NODE_EXTRA_CA_CERTS"):
        raise SetupError("Existing CA setting. Preserve it and verify trust before pairing.")
    print(f"OpenCode: {name} → {origin}/mcp\n"
          f"Save this token unencrypted in {directory} for your account? "
          "Programs running as you and administrators may read it.\n"
          "This also adds the verified CA to the shared OpenCode service and restarts it. "
          "Finish any active work first.")
    if input("Type YES to allow storage, trust and restart: ").strip() != "YES":
        raise SetupError("Cancelled. No credentials saved.")
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        token = getpass.getpass("Paste your Agent tokens value here (hidden): ").strip()
    private_directory(directory)
    try:
        with (directory / "ca.crt").open("x", encoding="ascii") as out:
            out.write(pem + "\n")
        save_token(directory, token)
    except BaseException:
        (directory / "ca.crt").unlink(missing_ok=True)
        directory.rmdir()
        raise
    stable_ca = str(directory / "ca.crt")
    print("Saved. Keep this private terminal open while OpenCode reconnects.", flush=True)
    try:
        if run(*service, "get", *setting):
            raise SetupError("CA setting changed during setup")
        run(*service, "set", *setting, stable_ca)
        if run(*service, "get", *setting) != stable_ca:
            raise SetupError("OpenCode did not persist the CA path")
        # A client may have relaunched the shared service during `set`.
        run(*service, "stop")
        started = run(*service, "start")
        if not started.startswith("http://") or run(*service, "status") != started:
            raise SetupError("OpenCode service startup was not confirmed")
    except SetupError:
        raise SetupError("Token saved. Service setup incomplete. Preserve the directory; "
                         "check the service CA path and startup before enabling MCP.") from None
    print("OpenCode service running. Connection unverified. The agent must merge the "
          "approved entry, run check-opencode and check-curl, and verify a native search.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("doctor").add_argument("--context", required=True)
    commands.add_parser("check-opencode").add_argument("--name", required=True)
    for command in ("verify", "check-curl", "pair-opencode", "trust-nss"):
        p = commands.add_parser(command)
        p.add_argument("--origin", required=True)
        p.add_argument("--ca", required=True, type=Path)
        p.add_argument("--sha256", required=True)
        if command == "pair-opencode":
            p.add_argument("--name", required=True)
        elif command == "trust-nss":
            p.add_argument("--database", required=True, type=Path)
    args = parser.parse_args()
    try:
        if args.command == "doctor":
            doctor(args.context)
        elif args.command == "check-opencode":
            check_opencode(args.name)
        elif args.command == "verify":
            verify(args.origin, args.ca, args.sha256)
        elif args.command == "check-curl":
            check_curl(args.origin, args.ca, args.sha256)
        elif args.command == "trust-nss":
            trust_nss(args.database, args.origin, args.ca, args.sha256)
        else:
            pair_opencode(args.name, args.origin, args.ca, args.sha256)
    except SetupError as error:
        print(f"Setup stopped: {error}", file=sys.stderr)
        return 1
    except (OSError, ValueError, EOFError, KeyboardInterrupt, getpass.GetPassWarning):
        print("Setup stopped. Check the approved paths, permissions and input.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
