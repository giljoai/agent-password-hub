"""AsyncSSH operations engine: hub-held Ed25519 keys, host-key pinning, ssh_run.

Public methods are safe to wire from owner endpoints and MCP tools. Private key
material and sudo passwords are never returned, logged or placed in an error
message; command output is capped and redacted before it is returned.
"""

from __future__ import annotations

import asyncio
from typing import Any, cast

import asyncssh

from .errors import (
    ActionNotRecordedError,
    BadKeyFormatError,
    HostKeyChangedError,
    HostKeyUnverifiedError,
    HubError,
    OperationFailedError,
    OperationTimeoutError,
    PassphraseProtectedKeyError,
    SudoNotAllowedError,
    ValidationError,
    logger,
    type_and_place,
)
from .models import AgentToken, Entry
from .operations import (
    HostKeyPin,
    HostKeyStore,
    RemoteAction,
    all_secret_strings,
    bool_value,
    check_still_allowed,
    check_token_access,
    has_field,
    load_entry_for_operation,
    plain_value,
    redacted_output,
    secret_text,
)
from .settings import DEFAULT_LIMITS, SettingsService
from .vault import Vault
from .workers import AGENTS, OWNER, Workers

DEFAULT_SSH_TIMEOUT_SECONDS = DEFAULT_LIMITS["ssh_run_timeout_seconds"]
DEFAULT_SSH_OUTPUT_LIMIT_BYTES = DEFAULT_LIMITS["ssh_run_output_limit_bytes"]
TRUNCATION_MARKER = "\n[output truncated]"
NOOP_COMMAND = "true"


def new_private_key() -> str:
    """A fresh Ed25519 private key as text."""
    return str(asyncssh.generate_private_key("ssh-ed25519").export_private_key().decode("ascii"))


class _PinnedHostKeyClient(asyncssh.SSHClient):
    """Validates the presented host key before authentication and records it."""

    def __init__(self, expected: str | None):
        super().__init__()
        self.expected = expected
        self.presented_key: str | None = None
        self.presented_fingerprint: str | None = None
        self.mismatch = False

    def validate_host_public_key(
        self, host: str, addr: str, port: int, key: asyncssh.SSHKey
    ) -> bool:
        del host, addr, port
        try:
            public = key.export_public_key().decode("ascii").strip()
            fingerprint = key.get_fingerprint()
        except Exception:
            return False
        self.presented_key = public
        self.presented_fingerprint = fingerprint
        if self.expected is None:
            return True
        if public == self.expected:
            return True
        self.mismatch = True
        return False


def _looks_passphrase_protected(text: str, exc: Exception) -> bool:
    message = str(exc).lower()
    if "passphrase" in message or "encrypted" in message:
        return True
    upper = text.upper()
    return "ENCRYPTED" in upper or "PROC-TYPE:" in upper


# Root's shell first throws away whatever is left on stdin. sudo does not read the
# password when it does not need one, and the agent's command must never find it there.
_SUDO_SCRIPT = 'cat >/dev/null && exec </dev/null && exec sh -c "$1"'
# Backslashes sit in double quotes because fish also escapes inside single quotes.
_SHELL_QUOTES = str.maketrans({"'": "'\"'\"'", "\\": "'\"\\\\\"'"})


def sudo_with_password(command: str) -> str:
    """Run the whole command under sudo, with no part of it outside or before sudo."""
    quoted = "'" + command.translate(_SHELL_QUOTES) + "'"
    return f"sudo -S -p '' -- sh -c '{_SUDO_SCRIPT}' sh {quoted}"


class SshEngine:
    """Entry-scoped hub-side SSH operations over AsyncSSH (key auth only)."""

    def __init__(self, vault: Vault, settings: SettingsService | None = None):
        self._vault = vault
        self._settings = settings or SettingsService(vault)
        self.host_keys = HostKeyStore(vault)

    # ---- entry configuration --------------------------------------------
    @staticmethod
    def _resolve_any(entry_ref: str, vault: Vault) -> Entry:
        store = vault._get_entries()
        try:
            return store.get(entry_ref, reveal_secrets=True)
        except HubError:
            return store.get_by_name(entry_ref, reveal_secrets=True)

    @staticmethod
    def _connection_params(entry: Entry) -> tuple[str, int, str]:
        host = (plain_value(entry, "host") or "").strip()
        if not host:
            raise ValidationError("Entry has no host field")
        port_raw = (plain_value(entry, "port") or "22").strip()
        try:
            port = int(port_raw)
        except ValueError as exc:
            raise ValidationError("SSH port must be an integer") from exc
        if port < 1 or port > 65535:
            raise ValidationError("SSH port is out of range")
        username = (plain_value(entry, "username") or "").strip()
        if not username:
            raise ValidationError("Entry has no username field")
        return host, port, username

    @staticmethod
    def _private_key_text(entry: Entry) -> str:
        key_text = secret_text(entry, "private_key")
        if not key_text or not key_text.strip():
            raise ValidationError("Entry has no private key")
        return key_text

    @staticmethod
    def _load_key(entry: Entry) -> asyncssh.SSHKey:
        key_text = SshEngine._private_key_text(entry)
        try:
            return asyncssh.import_private_key(key_text)
        except asyncssh.KeyEncryptionError as exc:
            raise PassphraseProtectedKeyError(
                "Private keys with a passphrase are not supported"
            ) from exc
        except (asyncssh.KeyImportError, ValueError, TypeError) as exc:
            if _looks_passphrase_protected(key_text, exc):
                raise PassphraseProtectedKeyError(
                    "Private keys with a passphrase are not supported"
                ) from exc
            raise BadKeyFormatError("Could not read private key") from exc

    def _limits(self) -> tuple[int, float]:
        limits = self._settings.get_limits()
        output_limit = limits.get("ssh_run_output_limit_bytes", DEFAULT_SSH_OUTPUT_LIMIT_BYTES)
        if not output_limit or output_limit <= 0:
            output_limit = DEFAULT_SSH_OUTPUT_LIMIT_BYTES
        max_timeout = limits.get("ssh_run_timeout_seconds", DEFAULT_SSH_TIMEOUT_SECONDS)
        if not max_timeout or max_timeout <= 0:
            max_timeout = DEFAULT_SSH_TIMEOUT_SECONDS
        return int(output_limit), float(max_timeout)

    def _activity(
        self,
        action: str,
        outcome: str,
        entry: Entry | None,
        *,
        token: AgentToken | None = None,
        source_address: str | None = None,
        field: str | None = None,
    ) -> None:
        self._vault._get_activity().record(
            action,
            outcome,
            token_id=token.id if token else None,
            token_name=token.name if token else None,
            entry_id=entry.id if entry else None,
            entry_name=entry.name if entry else None,
            field=field,
            source_address=source_address,
        )

    # ---- key management --------------------------------------------------
    @staticmethod
    def _public_key_instruction(entry: Entry) -> str:
        username = (plain_value(entry, "username") or "").strip() or "USER"
        host = (plain_value(entry, "host") or "").strip() or "HOST"
        return (
            f"Add this public key to the authorized keys for user {username} on machine "
            f"{host}, then confirm the connection using the hub entry {entry.name}."
        )

    def _save_key(
        self, entry: Entry, private_text: str, action: str, *, expected_revision: int | None
    ) -> Entry:
        with self._vault.change():
            updated = self._vault.update_entry(
                entry.id,
                expected_revision=(
                    entry.revision if expected_revision is None else expected_revision
                ),
                fields=[{"label": "private_key", "kind": "secret", "value": private_text}],
            )
            self._activity(action, "ok", entry, field="private_key")
        return updated

    @OWNER
    def generate_key(
        self, entry_ref: str, *, expected_revision: int | None = None
    ) -> dict[str, Any]:
        """Create an Ed25519 key pair, store the private half in the entry, return public."""
        entry = self._resolve_any(entry_ref, self._vault)
        if not has_field(entry, "private_key"):
            raise ValidationError("Entry has no private_key field")
        try:
            private_text = new_private_key()
            key = asyncssh.import_private_key(private_text)
            public_text = key.export_public_key().decode("ascii").strip()
            fingerprint = key.get_fingerprint()
        except asyncssh.KeyGenerationError as exc:  # pragma: no cover - defensive
            raise OperationFailedError("Could not generate key") from exc
        updated = self._save_key(
            entry, private_text, "ssh_key_generated", expected_revision=expected_revision
        )
        return {
            "entry": entry.name,
            "public_key": public_text,
            "algorithm": "ssh-ed25519",
            "fingerprint": fingerprint,
            "copyable_instruction": self._public_key_instruction(entry),
            "revision": updated.revision,
        }

    @OWNER
    def import_key(
        self, entry_ref: str, private_key: str, *, expected_revision: int | None = None
    ) -> dict[str, Any]:
        """Validate and store an existing private key; reject passphrase-protected keys."""
        if not isinstance(private_key, str) or not private_key.strip():
            raise BadKeyFormatError("Could not read private key")
        entry = self._resolve_any(entry_ref, self._vault)
        if not has_field(entry, "private_key"):
            raise ValidationError("Entry has no private_key field")
        try:
            key = asyncssh.import_private_key(private_key)
        except asyncssh.KeyEncryptionError as exc:
            raise PassphraseProtectedKeyError(
                "Private keys with a passphrase are not supported; the hub encrypts "
                "stored keys itself"
            ) from exc
        except (asyncssh.KeyImportError, ValueError, TypeError) as exc:
            if _looks_passphrase_protected(private_key, exc):
                raise PassphraseProtectedKeyError(
                    "Private keys with a passphrase are not supported; the hub encrypts "
                    "stored keys itself"
                ) from exc
            raise BadKeyFormatError("Could not read private key") from exc
        public_text = key.export_public_key().decode("ascii").strip()
        fingerprint = key.get_fingerprint()
        updated = self._save_key(
            entry,
            private_key.strip() + "\n",
            "ssh_key_imported",
            expected_revision=expected_revision,
        )
        return {
            "entry": entry.name,
            "public_key": public_text,
            "algorithm": key.get_algorithm(),
            "fingerprint": fingerprint,
            "copyable_instruction": self._public_key_instruction(entry),
            "revision": updated.revision,
        }

    # ---- connection ------------------------------------------------------
    async def _connect(
        self,
        entry: Entry,
        *,
        timeout: float,
        check_access_token: AgentToken | None = None,
        require_pinned: bool = False,
        workers: Workers = OWNER,
    ) -> tuple[asyncssh.SSHClientConnection, str | None, str | None, bool]:
        """Connect with key-only auth and pinned host key.

        Reads the pin once so the same pin guards validation and the returned
        pinned_existing flag. When require_pinned is set, refuses with
        HostKeyUnverifiedError instead of trusting an unpinned key.

        Returns (connection, presented_key, presented_fingerprint, pinned_existing).
        Raises HostKeyChangedError (storing the pending key) when the key differs.
        """
        if check_access_token is not None:
            check_token_access(self._vault, check_access_token, entry)
        host, port, username = self._connection_params(entry)
        keypair = self._load_key(entry)
        pin = await workers.finish(self.host_keys.get, entry.id)
        if require_pinned and pin is None:
            raise HostKeyUnverifiedError(
                "Host key is not pinned yet; the owner must run Test connection first"
            )
        expected = pin.host_key if pin is not None else None
        client = _PinnedHostKeyClient(expected)
        try:
            conn = await asyncssh.connect(
                host=host,
                port=port,
                username=username,
                client_keys=[keypair],
                password=None,
                agent_path=None,
                config=None,
                known_hosts=[],
                server_host_key_algs="default",
                client_factory=lambda: client,
                preferred_auth="publickey",
                connect_timeout=timeout,
                login_timeout=timeout,
            )
        except (
            asyncssh.KeyExchangeFailed,
            asyncssh.DisconnectError,
            OSError,
            asyncssh.Error,
        ) as exc:
            if client.mismatch and pin is not None and client.presented_key is not None:
                await workers.finish(
                    self.host_keys.record_pending,
                    entry.id,
                    client.presented_key,
                    client.presented_fingerprint or "",
                )
                raise HostKeyChangedError(
                    "Server host key changed; the owner must accept the new key"
                ) from exc
            if isinstance(exc, asyncssh.PermissionDenied):
                raise OperationFailedError("SSH authentication failed") from exc
            raise OperationFailedError("SSH connection failed") from exc
        except Exception as exc:
            logger.error("Unexpected error in an SSH connection: %s", type_and_place(exc))
            raise OperationFailedError("SSH connection failed") from exc
        if client.mismatch and pin is not None:
            conn.close()
            await conn.wait_closed()
            if client.presented_key is not None:
                await workers.finish(
                    self.host_keys.record_pending,
                    entry.id,
                    client.presented_key,
                    client.presented_fingerprint or "",
                )
            raise HostKeyChangedError(
                "Server host key changed; the owner must accept the new key"
            )
        return conn, client.presented_key, client.presented_fingerprint, pin is not None

    # ---- test connection -------------------------------------------------
    async def test_connection(self, entry_ref: str) -> dict[str, Any]:
        """Connect, run a no-op command and record the host key on success."""
        entry: Entry | None = None

        def prepare() -> tuple[Entry, float]:
            nonlocal entry  # a failure is recorded with what is known
            entry = load_entry_for_operation(self._vault, entry_ref)
            return entry, min(30.0, self._limits()[1])

        def save(found: Entry, key: str | None, fingerprint: str | None) -> HostKeyPin | None:
            pin = self.host_keys.get(found.id)
            if key is not None:
                pin = self.host_keys.record_verified(found.id, key, fingerprint or "")
                if pin.host_key != key:
                    self.host_keys.record_pending(found.id, key, fingerprint or "")
                    raise HostKeyChangedError(
                        "Server host key changed; the owner must accept the new key"
                    )
            self._activity("test_connection", "ok", found)
            return pin

        try:
            found, timeout = await OWNER.finish(prepare)
            conn, presented_key, presented_fp, had_pin = await self._connect(
                found, timeout=timeout
            )
            try:
                result = await conn.run(NOOP_COMMAND, check=False, timeout=timeout)
            finally:
                conn.close()
                await conn.wait_closed()
            if result.exit_status != 0:
                raise OperationFailedError("SSH test command failed")
            del had_pin
            pin = await OWNER.finish(save, found, presented_key, presented_fp)
            host, port, username = self._connection_params(found)
            return {
                "entry": found.name,
                "host": host,
                "port": port,
                "username": username,
                "host_key_fingerprint": pin.fingerprint if pin else presented_fp,
                "verified_at": pin.verified_at if pin else None,
                "ok": True,
            }
        except HubError as exc:
            await OWNER.finish(
                self._activity,
                "test_connection",
                "denied" if exc.code in {"HUB_MODE_NOT_ALLOWED"} else "error",
                entry,
            )
            raise

    # ---- ssh_run ---------------------------------------------------------
    async def ssh_run(
        self,
        entry_ref: str,
        command: str,
        *,
        sudo: bool = False,
        timeout_seconds: float | None = None,
        token: AgentToken | None = None,
        source_address: str | None = None,
    ) -> dict[str, Any]:
        """Run one command on the entry's stored host and return redacted output."""
        entry: Entry | None = None
        field = None
        action = RemoteAction()
        workers = AGENTS if token is not None else OWNER

        def prepare() -> tuple[Entry, int, float]:
            nonlocal entry  # a failure is recorded with what is known
            entry = load_entry_for_operation(self._vault, entry_ref, token=token)
            check_token_access(self._vault, token, entry)
            return entry, *self._limits()

        def save(found: Entry, key: str | None, had_pin: bool) -> None:
            if key is not None and had_pin:
                self.host_keys.touch_verified(found.id, expected_host_key=key)
            self._record_run("ok", found, token, source_address, field)

        try:
            found, output_limit, max_timeout = await workers.finish(prepare)
            if not isinstance(command, str) or not command.strip():
                raise ValidationError("Command is required")
            if "\x00" in command:
                raise ValidationError("Command contains an invalid character")
            if timeout_seconds is None:
                timeout = min(float(DEFAULT_SSH_TIMEOUT_SECONDS), max_timeout)
            else:
                if isinstance(timeout_seconds, bool) or not isinstance(
                    timeout_seconds, (int, float)
                ):
                    raise ValidationError("Timeout must be a number of seconds")
                if timeout_seconds <= 0:
                    raise ValidationError("Timeout must be positive")
                if timeout_seconds > max_timeout:
                    raise ValidationError("Timeout exceeds the hub maximum")
                timeout = float(timeout_seconds)

            sudo_password: str | None = None
            allow_sudo = bool_value(found, "allow_sudo", default=False)
            if sudo:
                if not allow_sudo:
                    raise SudoNotAllowedError("Sudo is not allowed for this entry")
                field = "sudo_password"
                sudo_password = secret_text(found, "sudo_password")
                if sudo_password is not None and sudo_password == "":
                    sudo_password = None

            host, port, username = self._connection_params(found)
            conn, presented_key, presented_fp, had_pin = await self._connect(
                found, timeout=min(timeout, 30.0), require_pinned=True, workers=workers
            )
            try:
                await workers.finish(check_still_allowed, self._vault, token)
                remote_command = command
                input_bytes: bytes | None = None
                if sudo:
                    if sudo_password is not None:
                        remote_command = sudo_with_password(command)
                        input_bytes = (sudo_password + "\n").encode("utf-8")
                    else:
                        remote_command = f"sudo -n {command}"
                try:
                    action.sent = True
                    result = await conn.run(
                        remote_command,
                        input=input_bytes,
                        encoding=None,
                        check=False,
                        timeout=timeout,
                    )
                    action.finished = result.exit_status is not None
                except asyncssh.TimeoutError as exc:
                    raise OperationTimeoutError("SSH command timed out") from exc
                except asyncssh.Error as exc:
                    raise OperationFailedError("SSH command failed") from exc
            finally:
                conn.close()
                await conn.wait_closed()

            secrets = all_secret_strings(found)
            if sudo_password:
                secrets.append(sudo_password)
            stdout_raw = cast(bytes, result.stdout) or b""
            stderr_raw = cast(bytes, result.stderr) or b""
            stdout, stdout_truncated = redacted_output(stdout_raw, secrets, output_limit)
            remaining = max(0, output_limit - len(stdout_raw))
            stderr, stderr_truncated = redacted_output(stderr_raw, secrets, remaining)
            if stdout_truncated:
                stdout += TRUNCATION_MARKER
            if stderr_truncated:
                stderr += TRUNCATION_MARKER
            exit_code = result.exit_status if result.exit_status is not None else -1
            with action.recording():
                await workers.finish(save, found, presented_key, had_pin)
            return {
                "exit_code": int(exit_code),
                "stdout": stdout,
                "stderr": stderr,
                "truncated": stdout_truncated or stderr_truncated,
            }
        except asyncio.CancelledError:
            with action.recording_cancelled():
                await workers.finish(
                    self._record_run, "error", entry, token, source_address, field
                )
            raise
        except ActionNotRecordedError:
            raise
        except HubError as exc:
            with action.recording():
                await workers.finish(
                    self._activity,
                    "ssh_run",
                    "denied"
                    if exc.code in {"SUDO_NOT_ALLOWED", "HUB_MODE_NOT_ALLOWED"}
                    else "error",
                    entry,
                    token=token,
                    source_address=source_address,
                    field=field,
                )
            raise
        except Exception as exc:
            logger.error("Unexpected error in ssh_run: %s", type_and_place(exc))
            with action.recording():
                await workers.finish(
                    self._record_run, "error", entry, token, source_address, field
                )
            raise OperationFailedError("SSH command failed") from exc

    def _record_run(
        self,
        outcome: str,
        entry: Entry | None,
        token: AgentToken | None,
        source_address: str | None,
        field: str | None,
    ) -> None:
        with self._vault.change():
            self._activity(
                "ssh_run",
                outcome,
                entry,
                token=token,
                source_address=source_address,
                field=field,
            )
            if entry is None:
                return
            if token is not None:
                self._vault._get_tokens().record_use(token.id, entry_id=entry.id)
            self._vault._get_entries().mark_used(
                entry.id, token_id=token.id if token else None
            )

    # ---- host-key acceptance --------------------------------------------
    @OWNER
    def accept_new_host_key(self, entry_ref: str) -> dict[str, Any]:
        """Owner action: accept the pending changed host key for an entry."""
        entry = self._resolve_any(entry_ref, self._vault)
        with self._vault.change():
            pin = self.host_keys.accept_pending(entry.id)
            self._activity("host_key_accepted", "ok", entry)
        return {
            "entry": entry.name,
            "fingerprint": pin.fingerprint,
            "accepted_at": pin.accepted_at,
        }

    @OWNER
    def host_key_status(self, entry_ref: str) -> dict[str, Any]:
        entry = self._resolve_any(entry_ref, self._vault)
        pin = self.host_keys.get(entry.id)
        if pin is None:
            return {"entry": entry.name, "pinned": False, "pending": False}
        return {
            "entry": entry.name,
            "pinned": True,
            "fingerprint": pin.fingerprint,
            "accepted_at": pin.accepted_at,
            "verified_at": pin.verified_at,
            "pending": pin.pending_host_key is not None,
            "pending_fingerprint": pin.pending_fingerprint,
        }
