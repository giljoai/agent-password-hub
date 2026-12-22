"""Owner-editable hub settings stored in the encrypted vault database."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from .db import Database, utcnow
from .errors import ValidationError
from .vault import Vault

DEFAULT_SERVER_INSTRUCTIONS = (
    "This is Giljo Agent Password HUB (APH), the owner's credential hub. Before asking "
    "the owner for any password, key or token, search here. Prefer `call_api` and "
    "`ssh_run` so the secret never leaves the hub. To run a program on this machine "
    "with a secret, use `run_with_secret`. Use `use_secret` only when a program needs "
    "the value on stdin or as a file. Run the returned command as given. Never print, echo, "
    "log or save a fetched value, never write it to a file unless the returned command "
    "does so, and never repeat it in a message."
)
DEFAULT_LINK_LIFETIME_SECONDS = 60
MIN_LINK_LIFETIME_SECONDS = 15
MAX_LINK_LIFETIME_SECONDS = 300
DEFAULT_ADDRESS_BINDING_ENABLED = True
MAX_INSTRUCTIONS_LENGTH = 10_000

DEFAULT_LIMITS: dict[str, int] = {
    "fetch_per_link_per_minute": 5,
    "fetch_per_ip_per_minute": 60,
    "login_per_ip_per_minute": 10,
    "call_api_body_limit_bytes": 1_048_576,
    "call_api_timeout_seconds": 30,
    "ssh_run_output_limit_bytes": 1_048_576,
    "ssh_run_timeout_seconds": 60,
}

_DEFAULT_ROW = {
    "server_instructions": DEFAULT_SERVER_INSTRUCTIONS,
    "link_lifetime_seconds": DEFAULT_LINK_LIFETIME_SECONDS,
    "address_binding_enabled": int(DEFAULT_ADDRESS_BINDING_ENABLED),
    "limits": json.dumps(DEFAULT_LIMITS, sort_keys=True),
}


@dataclass(frozen=True)
class HubSettings:
    server_instructions: str = DEFAULT_SERVER_INSTRUCTIONS
    link_lifetime_seconds: int = DEFAULT_LINK_LIFETIME_SECONDS
    address_binding_enabled: bool = DEFAULT_ADDRESS_BINDING_ENABLED
    show_owner_only_metadata: bool = False
    limits: dict[str, int] = field(default_factory=lambda: dict(DEFAULT_LIMITS))

    def to_dict(self) -> dict[str, Any]:
        return {
            "server_instructions": self.server_instructions,
            "link_lifetime_seconds": self.link_lifetime_seconds,
            "address_binding_enabled": self.address_binding_enabled,
            "show_owner_only_metadata": self.show_owner_only_metadata,
            "limits": dict(self.limits),
        }


def validate_instructions(text: str) -> str:
    if not isinstance(text, str):
        raise ValidationError("Server instructions must be text")
    if not text.strip():
        raise ValidationError("Server instructions must not be empty")
    if len(text) > MAX_INSTRUCTIONS_LENGTH:
        raise ValidationError("Server instructions are too long")
    return text


def validate_link_lifetime(seconds: Any) -> int:
    if isinstance(seconds, bool) or not isinstance(seconds, int):
        raise ValidationError("Link lifetime must be an integer number of seconds")
    if seconds < MIN_LINK_LIFETIME_SECONDS or seconds > MAX_LINK_LIFETIME_SECONDS:
        raise ValidationError(
            "Link lifetime must be between "
            f"{MIN_LINK_LIFETIME_SECONDS} and {MAX_LINK_LIFETIME_SECONDS} seconds"
        )
    return seconds


def validate_limits(limits: Any) -> dict[str, int]:
    if not isinstance(limits, dict):
        raise ValidationError("Limits must be an object of name to integer value")
    cleaned: dict[str, int] = {}
    for key, value in limits.items():
        if not isinstance(key, str) or not key.strip():
            raise ValidationError("Limit names must be non-empty text")
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValidationError(f"Limit {key} must be a non-negative integer")
        cleaned[key] = value
    return cleaned


class SettingsService:
    """Typed settings wrapper over the vault database.

    Reading never writes, so it also works on a full disk. The first change makes the row.
    """

    def __init__(self, vault: Vault):
        self._vault = vault
        self._login_limit: int | None = None

    def _db(self) -> Database:
        return self._vault._require_unlocked()

    def _row_to_settings(self, row: Any) -> HubSettings:
        try:
            limits_raw = json.loads(row["limits"]) if row["limits"] else {}
        except (TypeError, ValueError):
            limits_raw = {}
        merged_limits = dict(DEFAULT_LIMITS)
        if isinstance(limits_raw, dict):
            for key, value in limits_raw.items():
                if isinstance(key, str) and isinstance(value, int) and not isinstance(value, bool):
                    merged_limits[key] = value
        return HubSettings(
            server_instructions=row["server_instructions"],
            link_lifetime_seconds=int(row["link_lifetime_seconds"]),
            address_binding_enabled=bool(int(row["address_binding_enabled"])),
            show_owner_only_metadata=row["show_owner_only_metadata"] == 1,
            limits=merged_limits,
        )

    def _row(self) -> Any:
        row = self._db().query_one("SELECT * FROM settings WHERE id = 1")
        return row or {**_DEFAULT_ROW, "show_owner_only_metadata": 0}

    def get(self) -> HubSettings:
        settings = self._row_to_settings(self._row())
        if self._login_limit is None:
            self._login_limit = settings.limits["login_per_ip_per_minute"]
        return settings

    def login_limit(self) -> int:
        """Sign-ins a minute for each address. Anyone can make the hub ask for this, so it
        comes from memory. Only this process changes it."""
        if self._login_limit is None:
            self.get()
        assert self._login_limit is not None
        return self._login_limit

    def get_server_instructions(self) -> str:
        return str(self._row()["server_instructions"])

    def get_link_lifetime_seconds(self) -> int:
        return int(self._row()["link_lifetime_seconds"])

    def is_address_binding_enabled(self) -> bool:
        return bool(int(self._row()["address_binding_enabled"]))

    def get_limits(self) -> dict[str, int]:
        return self.get().limits

    def update(
        self,
        *,
        server_instructions: str | None = None,
        link_lifetime_seconds: int | None = None,
        address_binding_enabled: bool | None = None,
        show_owner_only_metadata: bool | None = None,
        limits: dict[str, int] | None = None,
    ) -> HubSettings:
        if server_instructions is not None:
            validate_instructions(server_instructions)
        if link_lifetime_seconds is not None:
            validate_link_lifetime(link_lifetime_seconds)
        if address_binding_enabled is not None and not isinstance(address_binding_enabled, bool):
            raise ValidationError("Address binding setting must be true or false")
        if show_owner_only_metadata is not None and not isinstance(show_owner_only_metadata, bool):
            raise ValidationError("Owner-only visibility must be true or false")
        if limits is not None:
            limits = validate_limits(limits)

        current = self.get()
        new_instructions = (
            current.server_instructions if server_instructions is None else server_instructions
        )
        new_lifetime = (
            current.link_lifetime_seconds
            if link_lifetime_seconds is None
            else link_lifetime_seconds
        )
        new_binding = (
            current.address_binding_enabled
            if address_binding_enabled is None
            else address_binding_enabled
        )
        new_limits = current.limits if limits is None else limits

        db = self._db()
        with db.transaction() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO settings (id, server_instructions, "
                "link_lifetime_seconds, address_binding_enabled, limits, updated_at) "
                "VALUES (1, ?, ?, ?, ?, ?)",
                (*_DEFAULT_ROW.values(), utcnow()),
            )
            conn.execute(
                "UPDATE settings SET server_instructions = ?, link_lifetime_seconds = ?, "
                "show_owner_only_metadata = COALESCE(?, show_owner_only_metadata), "
                "address_binding_enabled = ?, limits = ?, updated_at = ? WHERE id = 1",
                (
                    new_instructions,
                    new_lifetime,
                    show_owner_only_metadata,
                    1 if new_binding else 0,
                    json.dumps(new_limits, sort_keys=True),
                    utcnow(),
                ),
            )
            saved = self.get()
        self._login_limit = saved.limits["login_per_ip_per_minute"]
        return saved

    def set_server_instructions(self, text: str) -> HubSettings:
        return self.update(server_instructions=text)

    def set_link_lifetime_seconds(self, seconds: int) -> HubSettings:
        return self.update(link_lifetime_seconds=seconds)

    def set_address_binding_enabled(self, enabled: bool) -> HubSettings:
        return self.update(address_binding_enabled=enabled)

    def set_limits(self, limits: dict[str, int]) -> HubSettings:
        return self.update(limits=limits)
