"""API application state, configuration and service wiring (shared by routers)."""

from __future__ import annotations

import contextlib
import logging
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .api_call import ApiCallEngine
from .approvals import ApprovalService
from .backup import delete_old_restore_files
from .backup_job import BackupJob
from .errors import (
    DatabaseMissingError,
    HubError,
    NotFoundError,
    RestoreUnfinishedError,
    logger,
)
from .fetch_links import FetchLinkService, RateLimiter
from .models import ImportProposal
from .sessions import SessionService
from .settings import SettingsService
from .ssh_ops import SshEngine
from .tokens import insecure_mcp_enabled
from .vault import Vault

DEFAULT_MAX_BODY_BYTES = 64 * 1024 * 1024
DEFAULT_IMPORT_PROPOSAL_TTL_SECONDS = 1800

# What happened at the last process start. Used for the hub log and, for a
# signed-in owner, on the Settings page. Never add values or exception text.
STARTUP_MESSAGES = {
    "opened": "The hub opened the vault by itself with the key file.",
    "off": "The vault stayed locked because automatic opening was off.",
    "not_configured": (
        "The vault stayed locked because GPH_KEY_FILE_PATH was not set, so the hub had no "
        "key file to read."
    ),
    "file_missing": (
        "The vault stayed locked because there was no key file at the startup path. This is "
        "normal if you do not use a key file."
    ),
    "file_unsafe": (
        "The vault stayed locked because the key file was not safe to use. It must be a normal "
        "file, not a link, owned by the user that runs the hub, with mode 0600."
    ),
    "wrong_key": "The vault stayed locked because the key file does not open this vault.",
    "insecure_mode": (
        "The vault stayed locked because GPH_INSECURE_MCP was on. Agents need no token in that "
        "mode, so the hub never opens the vault by itself."
    ),
    "restore_unfinished": RestoreUnfinishedError().message,
    "database_missing": DatabaseMissingError().message,
    "error": (
        "The vault stayed locked because opening it failed. The hub log shows the type of error."
    ),
}
_STARTUP_ERROR_CODES = {
    "KEY_FILE_OFF": "off",
    "KEY_FILE_MISSING": "file_missing",
    "INSECURE_KEY_FILE": "file_unsafe",
    "KEY_FILE_WRONG": "wrong_key",
    "RESTORE_UNFINISHED": "restore_unfinished",
    "DATABASE_MISSING": "database_missing",
}


@dataclass
class AppConfig:
    """Runtime configuration for the HTTP application.

    ``secure_cookies`` defaults to True and must stay True behind HTTPS. It may be
    set False only for local plain-HTTP tests.
    """

    db_path: Path
    secure_cookies: bool = True
    cookie_name: str = "gph_session"
    csrf_cookie_name: str = "gph_csrf"
    idle_timeout_seconds: int = 1800
    reauth_max_age_seconds: int = 300
    cookie_max_age_seconds: int = 12 * 3600
    login_per_ip_per_minute: int = 10
    key_file_path: Path | None = None
    backup_dir: Path | None = None
    import_proposal_ttl_seconds: int = DEFAULT_IMPORT_PROPOSAL_TTL_SECONDS
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES
    extra: dict[str, Any] = field(default_factory=dict)


class HubState:
    """Mutable service container attached to ``app.state.hub``.

    Other routers (MCP and one-time fetch) share these objects: ``vault``,
    ``settings``, ``sessions``, ``fetch_links``, ``fetch_limiter`` and
    ``login_limiter``. Bootstrap and restore replace ``vault`` and rebuild the
    services that depend on it; consumers should read the attributes from this
    object per request rather than caching the services.
    """

    def __init__(self, vault: Vault, config: AppConfig):
        self.vault = vault
        self.config = config
        self.login_limiter = RateLimiter()
        self.fetch_limiter = RateLimiter()
        self.deposit_limiter = RateLimiter()
        self.import_proposals: dict[str, tuple[list[ImportProposal], float]] = {}
        # Files the scan did not read, as (name, reason), for the result page.
        self.import_skipped: dict[str, list[tuple[str, str]]] = {}
        self.startup_status = "off"
        self._app_state: Any = None
        self.backups = BackupJob(self)
        self._build_services()

    def _build_services(self) -> None:
        self.settings = SettingsService(self.vault)
        self.sessions = SessionService(
            self.vault,
            idle_timeout_seconds=self.config.idle_timeout_seconds,
            reauth_max_age_seconds=self.config.reauth_max_age_seconds,
        )
        self.fetch_links = FetchLinkService(
            self.vault, settings=self.settings, rate_limiter=self.fetch_limiter
        )
        self.api_call = ApiCallEngine(self.vault, self.settings)
        self.ssh_ops = SshEngine(self.vault, self.settings)
        self.approvals = ApprovalService(self.vault)
        from .maintenance import MaintenanceService

        self.maintenance = MaintenanceService(
            self.vault, limiter=self.deposit_limiter
        )
        # Expose the limiter on the vault so a MaintenanceService built outside
        # HubState (e.g. through Vault.maintenance) shares the same bucket.
        self.vault._deposit_limiter = self.deposit_limiter
        self.vault.wake_backups = self.backups.wake
        self.backups.reset()
        self._sync()

    def bind_app_state(self, app_state: Any) -> None:
        self._app_state = app_state
        self._sync()

    def _sync(self) -> None:
        if self._app_state is None:
            return
        self._app_state.hub = self
        self._app_state.vault = self.vault
        self._app_state.settings = self.settings
        self._app_state.sessions = self.sessions
        self._app_state.fetch_links = self.fetch_links
        self._app_state.api_call = self.api_call
        self._app_state.ssh_ops = self.ssh_ops
        self._app_state.maintenance = self.maintenance
        self._app_state.fetch_limiter = self.fetch_limiter
        self._app_state.login_limiter = self.login_limiter
        self._app_state.deposit_limiter = self.deposit_limiter
        self._app_state.config = self.config

    def open_at_startup(self) -> None:
        """Try the opted-in key file once, at process start. Never creates a session.

        Every failure leaves the hub running with a locked vault.
        """
        error = ""
        try:
            if (blocked := self.vault.blocked_by) is not None:
                raise blocked
            delete_old_restore_files(self.vault.db_path)
            if insecure_mcp_enabled():
                self.startup_status = "insecure_mode"
            elif self.config.key_file_path is None:
                self.startup_status = "not_configured"
            elif self.vault.db_path.exists():
                self.vault.unlock_with_key_file(self.config.key_file_path)
                self.startup_status = "opened"
        except Exception as exc:
            code = exc.code if isinstance(exc, HubError) else ""
            self.startup_status = _STARTUP_ERROR_CODES.get(code, "error")
            if self.startup_status == "error":
                error = f" ({code or type(exc).__name__})"
        failed = self.startup_status in {
            "file_unsafe", "wrong_key", "restore_unfinished", "database_missing", "error",
        }
        logger.log(
            logging.WARNING if failed else logging.INFO,
            "Hub start: %s%s",
            STARTUP_MESSAGES[self.startup_status],
            error,
        )

    def replace_vault(self, vault: Vault) -> None:
        if vault is not self.vault:
            # A sign-in still running on the old object must not open it again.
            self.vault.retire()
        self.vault = vault
        self._build_services()

    def purge_import_proposals(self) -> None:
        cutoff = time.time() - self.config.import_proposal_ttl_seconds
        for key, (_, created) in list(self.import_proposals.items()):
            if created < cutoff:
                self.import_proposals.pop(key, None)
        for key in list(self.import_skipped):
            if key not in self.import_proposals:
                self.import_skipped.pop(key, None)

    @contextlib.contextmanager
    def import_proposal(self, import_id: str) -> Iterator[list[ImportProposal]]:
        """The proposals for one request at a time, so nothing is imported twice. After
        a failure they are there again."""
        cached = self.import_proposals.pop(import_id, None)
        if cached is None:
            raise NotFoundError("Import proposal not found or expired")
        try:
            yield cached[0]
        except BaseException:
            self.import_proposals[import_id] = cached
            raise
