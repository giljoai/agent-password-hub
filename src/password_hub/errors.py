"""Structured error hierarchy for the password hub core library."""

from __future__ import annotations

from typing import Any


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


class BackupError(HubError):
    code = "BACKUP_FAILED"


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


class OperationTimeoutError(HubError):
    code = "OPERATION_TIMEOUT"


class HubModeNotAllowedError(HubError):
    code = "HUB_MODE_NOT_ALLOWED"
