"""Structured error hierarchy for the password hub core library."""

from __future__ import annotations

import builtins
import logging
import re
import traceback
from pathlib import Path
from typing import Any

# The one logger for all hub code. uvicorn shows it in the container log; the MCP library
# raises the level of every other logger to ERROR. Never log values or exception text.
logger = logging.getLogger("uvicorn.error")


def type_and_place(exc: BaseException) -> str:
    """What the log may say about an unexpected error. Its text can quote a value, such as
    a password in an address. Of wrapped errors only the first one is named."""
    for _ in range(20):  # causes can form a circle
        inner = exc.exceptions[0] if isinstance(exc, BaseExceptionGroup) else exc.__cause__
        if inner is None:
            break
        exc = inner
    frames = traceback.extract_tb(exc.__traceback__)
    here = [frame for frame in frames if Path(frame.filename).parent == Path(__file__).parent]
    place = [f" at {Path(frame.filename).name}:{frame.lineno}" for frame in here or frames]
    return type(exc).__name__ + "".join(place[-1:])


def _of_finished_traceback(text: str) -> str:
    """The same for a traceback that is already text. Only names that cannot be a value."""
    names = re.findall(r"^[ |]*(\w+)(?=:|$)", text, re.MULTILINE)
    errors = [name for name in names if str(getattr(builtins, name, "")).endswith("Error'>")]
    places = re.findall(r'/password_hub/(\w+\.py)", line (\d+)', text)
    place = [f" at {name}:{line}" for name, line in places[-1:]]
    return "".join([*(errors[-1:] or ["error"]), *place])


class _NoErrorText(logging.Filter):
    """Writes ``type_and_place`` instead of the traceback and the text of an error."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:
            message = "A message that does not fit its values"
        if record.exc_info and record.exc_info[1] is not None:
            # asyncio repeats the error in the lines after the first one.
            what = message.partition("\n")[0], type_and_place(record.exc_info[1])
        elif "Traceback (most recent call last)" in message:
            # Starlette sends uvicorn such a text if the start or the stop fails.
            what = "Error at start or stop", _of_finished_traceback(message)
        else:
            return True
        record.msg, record.args = "%s: %s", what
        record.exc_info = record.exc_text = None
        return True


_NO_ERROR_TEXT = _NoErrorText()


def keep_error_text_out_of_the_log() -> None:
    """For every logger of the process: the MCP library, uvicorn and asyncio log an
    unexpected error with its full text. Call this when the log is set up."""
    found = [logging.getLogger(), *logging.Logger.manager.loggerDict.values()]
    for item in found:
        for handler in item.handlers if isinstance(item, logging.Logger) else ():
            handler.addFilter(_NO_ERROR_TEXT)


class HubError(Exception):
    """Base error with a stable machine-readable code."""

    code = "HUB_ERROR"

    def __init__(
        self, message: str, *, code: str | None = None, details: dict[str, Any] | None = None
    ):
        super().__init__(message)
        self.message = message
        if code is not None:
            self.code = code
        self.details = details or {}

    def to_dict(self) -> dict[str, Any]:
        return {"code": self.code, "message": self.message, "details": self.details}


class HubLockedError(HubError):
    code = "HUB_LOCKED"

    def __init__(self, message: str = "Vault is locked"):
        super().__init__(message)


class DatabaseBusyError(HubError):
    """Another connection holds the database. Nothing is wrong with the request."""

    code = "DB_BUSY"

    def __init__(self) -> None:
        super().__init__("Another process is using the database. Wait a moment and try again.")


class VaultDiskError(HubError):
    """The disk with the vault data is full or reports an error. Nothing is wrong with the
    request."""

    def __init__(self, *, full: bool) -> None:
        super().__init__(
            "The disk with the vault data is full, so the hub could not finish this. Make free "
            "space there, then check the result and try again."
            if full
            else "The hub could not read or write the vault data on its disk. Check the disk, its "
            "free space and the access to the folder. Then check if your last change was saved.",
            code="DISK_FULL" if full else "DISK_ERROR",
        )
        # For a page that the owner can still read.
        self.warning = (
            "The disk with the vault data is full. The hub cannot save anything, and agents get "
            "errors, until there is free space."
            if full
            else "The hub cannot write the vault data to its disk. Check the disk, its free space "
            "and the access to the folder."
        )


class ValidationError(HubError):
    code = "VALIDATION_ERROR"


class NotFoundError(HubError):
    code = "NOT_FOUND"


class ConflictError(HubError):
    code = "CONFLICT"


class DuplicateNameError(HubError):
    code = "DUPLICATE_NAME"


class AuthError(HubError):
    code = "AUTH_FAILED"


class RecoveryError(HubError):
    code = "RECOVERY_FAILED"


class TokenError(HubError):
    code = "TOKEN_INVALID"


class TokenEndedError(TokenError):
    """The end date of the token has passed. Only the holder of the token reads this."""

    def __init__(self, token_id: str) -> None:
        super().__init__(
            "This agent token has ended. Stop and ask the owner to extend it on the Agent "
            "tokens page. Do not retry in a loop."
        )
        self.token_id = token_id


class BackupError(HubError):
    code = "BACKUP_FAILED"


class RestoreUnfinishedError(BackupError):
    """An earlier restore stopped and cannot be repaired. Shown without a sign-in, so
    the message names no file."""

    code = "RESTORE_UNFINISHED"

    def __init__(self) -> None:
        super().__init__(
            "An earlier restore did not finish, and the hub could not repair it. The vault "
            "stays locked. Your password is not the problem. Stop the hub, keep every file "
            "beside the vault and make a copy of the folder. The Help page explains what you "
            "can try next.",
            details={"rollback_complete": False, "snapshots_retained": True},
        )


class DatabaseMissingError(HubError):
    """Keys without their database. A new vault would overwrite them. Shown without a
    sign-in, so the message names no file."""

    code = "DATABASE_MISSING"

    def __init__(self) -> None:
        super().__init__(
            "The key data of an earlier vault is here, but its database is missing. The hub "
            "creates no new vault, because that would destroy these keys. Put the database "
            "file back, or move the key data away first. Never delete the only copy."
        )


class ImportError_(HubError):
    code = "IMPORT_ERROR"


class LinkGoneError(HubError):
    """Uniform failure for expired, used, wrong-address or unknown fetch links."""

    code = "LINK_GONE"
    http_status = 410

    def __init__(self, message: str = "Link is no longer available"):
        super().__init__(message)


class DepositGoneError(HubError):
    """Uniform failure for unknown, expired, used, wrong-address or revoked deposits."""

    code = "DEPOSIT_GONE"
    http_status = 410

    def __init__(self, message: str = "Deposit is no longer available"):
        super().__init__(message)


class HostMismatchError(HubError):
    code = "HOST_MISMATCH"


class RedirectRefusedError(HubError):
    code = "REDIRECT_REFUSED"


class WritesNotAllowedError(HubError):
    code = "WRITES_NOT_ALLOWED"


class HeaderOverrideRefusedError(HubError):
    code = "HEADER_OVERRIDE_REFUSED"


class SudoNotAllowedError(HubError):
    code = "SUDO_NOT_ALLOWED"


class HostKeyChangedError(HubError):
    code = "HOST_KEY_CHANGED"


class HostKeyUnverifiedError(HubError):
    code = "HOST_KEY_UNVERIFIED"


class BadKeyFormatError(HubError):
    code = "BAD_KEY_FORMAT"


class PassphraseProtectedKeyError(HubError):
    code = "PASSPHRASE_PROTECTED_KEY"


class OperationFailedError(HubError):
    code = "OPERATION_FAILED"


class ActionNotRecordedError(HubError):
    """The action left the hub, and the hub then failed to record it."""

    code = "ACTION_NOT_RECORDED"

    def __init__(self, *, finished: bool) -> None:
        super().__init__(
            (
                "The action already ran, but the hub could not complete its record. This does "
                "not say that the action succeeded."
                if finished
                else "The action was sent, but the hub does not know how it ended and could not "
                "complete its record. It may have run."
            )
            + " Do not repeat it before you check the result."
        )


class OperationTimeoutError(HubError):
    code = "OPERATION_TIMEOUT"


class HubModeNotAllowedError(HubError):
    code = "HUB_MODE_NOT_ALLOWED"


class ApprovalRequiredError(HubError):
    """The entry asks the owner first, and the owner did not allow this use yet."""

    code = "APPROVAL_REQUIRED"

    def __init__(self) -> None:
        super().__init__(
            "The owner must allow this use on the hub website. Ask the owner, then send "
            "the same call again."
        )


class ApprovalRefusedError(HubError):
    code = "APPROVAL_REFUSED"

    def __init__(self) -> None:
        super().__init__("The owner refused this use.")


class ApprovalLimitError(HubError):
    code = "APPROVAL_LIMIT"

    def __init__(self) -> None:
        super().__init__(
            "Too many of your requests wait for the owner. Ask the owner to decide them, "
            "or wait 10 minutes."
        )


# Answers that say nothing about the password or the request itself. The website, the
# owner API and deposits use the same status for them.
UNAVAILABLE_STATUS = {
    "HUB_LOCKED": 423,
    "DB_BUSY": 503,
    "DISK_FULL": 507,
    "DISK_ERROR": 500,
    "RESTORE_UNFINISHED": 409,
    "DATABASE_MISSING": 409,
    "KEYS_NOT_SAVED": 500,
}
