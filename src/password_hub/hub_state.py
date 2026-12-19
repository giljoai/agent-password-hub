"""API application state, configuration and service wiring (shared by routers)."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .api_call import ApiCallEngine
from .fetch_links import FetchLinkService, RateLimiter
from .models import ImportProposal
from .sessions import SessionService
from .settings import SettingsService
from .ssh_ops import SshEngine
from .vault import Vault

DEFAULT_MAX_BODY_BYTES = 64 * 1024 * 1024
DEFAULT_IMPORT_PROPOSAL_TTL_SECONDS = 1800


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
        self._app_state: Any = None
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
        from .maintenance import MaintenanceService

        self.maintenance = MaintenanceService(
            self.vault, limiter=self.deposit_limiter
        )
        # Expose the limiter on the vault so a MaintenanceService built outside
        # HubState (e.g. through Vault.maintenance) shares the same bucket.
        self.vault._deposit_limiter = self.deposit_limiter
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

    def replace_vault(self, vault: Vault) -> None:
        self.vault = vault
        self._build_services()

    def purge_import_proposals(self) -> None:
        cutoff = time.time() - self.config.import_proposal_ttl_seconds
        stale = [key for key, (_, created) in self.import_proposals.items() if created < cutoff]
        for key in stale:
            del self.import_proposals[key]
