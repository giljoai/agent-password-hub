"""Keyring: wraps the database key by owner password and recovery key.

The keyring is a small JSON file stored next to the encrypted database. It holds
only independently wrapped copies of the random database key, never the password
or recovery key itself.
"""

from __future__ import annotations

import base64
import json
import os
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import crypto
from .errors import AuthError, RecoveryError, ValidationError

KR_VERSION = 1
AAD_PASSWORD = b"password-hub-db-key-v1:password"
AAD_RECOVERY = b"password-hub-db-key-v1:recovery"


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


@dataclass
class _Envelope:
    kdf: str
    salt: bytes
    wrapped: bytes

    def to_dict(self) -> dict[str, str]:
        return {"kdf": self.kdf, "salt": _b64e(self.salt), "wrapped": _b64e(self.wrapped)}

    @classmethod
    def from_dict(cls, data: Any) -> _Envelope:
        if not isinstance(data, dict):
            raise ValueError("envelope must be an object")
        kdf = data["kdf"]
        salt = data["salt"]
        wrapped = data["wrapped"]
        if not isinstance(kdf, str) or not isinstance(salt, str) or not isinstance(wrapped, str):
            raise ValueError("envelope fields must be strings")
        return cls(kdf=kdf, salt=_b64d(salt), wrapped=_b64d(wrapped))


def keyring_path(db_path: Path | str) -> Path:
    return Path(str(db_path) + ".keyring.json")


class Keyring:
    def __init__(self, path: Path, password: _Envelope, recovery: _Envelope):
        self.path = path
        self.password_envelope = password
        self.recovery_envelope = recovery

    @classmethod
    def new(
        cls, db_path: Path | str, db_key: bytes, password: str, recovery_key: str
    ) -> Keyring:
        """Keys for a new vault. Not saved yet."""
        if not password:
            raise ValidationError("Password must not be empty")
        pw_salt = os.urandom(crypto.SALT_BYTES)
        pw_kek = crypto.derive_key(password, pw_salt)
        pw_wrapped = crypto.wrap_key(pw_kek, db_key, AAD_PASSWORD)

        rec_salt = os.urandom(crypto.SALT_BYTES)
        rec_kek = crypto.derive_key_from_recovery(recovery_key, rec_salt)
        rec_wrapped = crypto.wrap_key(rec_kek, db_key, AAD_RECOVERY)

        return cls(
            keyring_path(db_path),
            _Envelope(kdf="argon2id", salt=pw_salt, wrapped=pw_wrapped),
            _Envelope(kdf="hkdf-sha256", salt=rec_salt, wrapped=rec_wrapped),
        )

    @classmethod
    def create(
        cls, db_path: Path | str, db_key: bytes, password: str, recovery_key: str
    ) -> Keyring:
        kr = cls.new(db_path, db_key, password, recovery_key)
        kr.save()
        return kr

    @classmethod
    def load(cls, db_path: Path | str) -> Keyring:
        path = keyring_path(db_path)
        if not path.exists():
            raise AuthError("Keyring not found")
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("keyring must be an object")
            if int(data.get("version", 0)) != KR_VERSION:
                raise AuthError("Unsupported keyring version")
            password = _Envelope.from_dict(data["password"])
            recovery = _Envelope.from_dict(data["recovery"])
        except AuthError:
            raise
        except Exception as exc:
            raise AuthError(
                "Keyring file is corrupt", code="KEYRING_CORRUPT"
            ) from exc
        if password.kdf != "argon2id" or recovery.kdf != "hkdf-sha256":
            raise AuthError("Keyring file has an unsupported envelope", code="KEYRING_CORRUPT")
        if len(password.salt) != crypto.SALT_BYTES or len(recovery.salt) != crypto.SALT_BYTES:
            raise AuthError("Keyring file is corrupt", code="KEYRING_CORRUPT")
        return cls(path, password, recovery)

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": KR_VERSION,
            "password": self.password_envelope.to_dict(),
            "recovery": self.recovery_envelope.to_dict(),
        }

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(self.to_dict(), indent=2, sort_keys=True).encode("utf-8")
        _atomic_write(self.path, payload, mode=0o600)

    def unwrap_password(self, password: str) -> bytes:
        try:
            kek = crypto.derive_key(password, self.password_envelope.salt)
            return crypto.unwrap_key(kek, self.password_envelope.wrapped, AAD_PASSWORD)
        except Exception as exc:
            raise AuthError("Incorrect password") from exc

    def unwrap_recovery(self, recovery_key: str) -> bytes:
        try:
            kek = crypto.derive_key_from_recovery(recovery_key, self.recovery_envelope.salt)
            return crypto.unwrap_key(kek, self.recovery_envelope.wrapped, AAD_RECOVERY)
        except Exception as exc:
            raise RecoveryError("Invalid recovery key") from exc

    @staticmethod
    def _password_envelope(db_key: bytes, password: str) -> _Envelope:
        salt = os.urandom(crypto.SALT_BYTES)
        kek = crypto.derive_key(password, salt)
        return _Envelope("argon2id", salt, crypto.wrap_key(kek, db_key, AAD_PASSWORD))

    @staticmethod
    def _recovery_envelope(db_key: bytes, recovery_key: str) -> _Envelope:
        salt = os.urandom(crypto.SALT_BYTES)
        kek = crypto.derive_key_from_recovery(recovery_key, salt)
        return _Envelope("hkdf-sha256", salt, crypto.wrap_key(kek, db_key, AAD_RECOVERY))

    def rewrapped(
        self, db_key: bytes, password: str, recovery_key: str | None = None
    ) -> Keyring:
        """A copy with a new password and, if given, a new recovery key. Not saved yet."""
        return Keyring(
            self.path,
            self._password_envelope(db_key, password),
            self.recovery_envelope
            if recovery_key is None
            else self._recovery_envelope(db_key, recovery_key),
        )

    def envelopes_dict(self) -> dict[str, Any]:
        return {
            "password": self.password_envelope.to_dict(),
            "recovery": self.recovery_envelope.to_dict(),
        }

    @classmethod
    def from_envelopes(cls, path: Path, envelopes: dict[str, Any]) -> Keyring:
        return cls(
            path,
            _Envelope.from_dict(envelopes["password"]),
            _Envelope.from_dict(envelopes["recovery"]),
        )


def _atomic_write(path: Path, data: bytes, mode: int | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp-", dir=str(path.parent))
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if mode is not None:
            os.chmod(tmp, mode)
        os.replace(tmp, path)
        _fsync_dir(path.parent)
    finally:
        if tmp.exists():
            tmp.unlink()


def _fsync_dir(directory: Path) -> None:
    try:
        fd = os.open(str(directory), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def write_key_file(path: Path | str, db_key: bytes) -> Path:
    """Write the database key for unattended unlock, enforcing owner-only 0600 mode."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    _atomic_write(target, db_key.hex().encode("ascii"), mode=0o600)
    return target


def read_key_file(path: Path | str) -> bytes:
    """Read an opt-in key file safely.

    Opens with O_NOFOLLOW, validates ownership, regular-file type, mode 0600 and
    size on the open descriptor (no stat/read TOCTOU), then parses 64 hex chars.
    """
    target = Path(path)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(target), flags)
    except FileNotFoundError as exc:
        raise AuthError("Key file not found", code="KEY_FILE_MISSING") from exc
    except OSError as exc:
        raise AuthError(
            "Key file could not be opened safely", code="INSECURE_KEY_FILE"
        ) from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise AuthError("Key file must be a regular file", code="INSECURE_KEY_FILE")
        if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
            raise AuthError(
                "Key file must be owned by the current user", code="INSECURE_KEY_FILE"
            )
        mode = stat.S_IMODE(st.st_mode)
        if mode != 0o600:
            raise AuthError(
                "Key file permissions are too open; expected 0600",
                code="INSECURE_KEY_FILE",
                details={"mode": oct(mode)},
            )
        max_key_file = 4096
        if st.st_size <= 0 or st.st_size > max_key_file:
            raise AuthError("Key file is malformed", code="KEY_FILE_WRONG")
        chunks: list[bytes] = []
        remaining = max_key_file + 1
        while remaining > 0:
            chunk = os.read(fd, min(4096, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        if len(data) > max_key_file:
            raise AuthError("Key file is malformed", code="KEY_FILE_WRONG")
    finally:
        os.close(fd)
    try:
        raw = data.decode("ascii").strip()
        key = bytes.fromhex(raw)
    except (UnicodeDecodeError, ValueError) as exc:
        raise AuthError("Key file is malformed", code="KEY_FILE_WRONG") from exc
    if len(key) != 32:
        raise AuthError("Key file is malformed", code="KEY_FILE_WRONG")
    return key
