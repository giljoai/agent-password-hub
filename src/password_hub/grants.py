"""Per-token maintenance grants: independent, default-off scopes.

Four mutually independent scopes may be granted to an agent token by the owner:

* ``create_entry``            create a new typed entry in the vault
* ``update_entry_metadata``   edit aliases, description, usage notes and ip_address only
* ``rotate_secret``           replace the value of one existing secret field via a
                              write-only HTTPS deposit (never an MCP argument)
* ``request_retirement``      ask for an entry to be retired; the owner decides

Every grant is persisted in ``token_grants`` (one row per token and scope, stamped
with who granted it and when). A token with no row for a scope has that scope off,
which is also the state for all tokens that existed before migration 004. Revoking a
grant sets ``revoked_at`` so the gap is visible in the database while the effective
grant set only includes active rows.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .db import Database, utcnow
from .errors import HubError, NotFoundError, TokenError, ValidationError
from .models import AgentToken

SCOPE_CREATE_ENTRY = "create_entry"
SCOPE_UPDATE_ENTRY_METADATA = "update_entry_metadata"
SCOPE_ROTATE_SECRET = "rotate_secret"
SCOPE_REQUEST_RETIREMENT = "request_retirement"

SCOPES: tuple[str, ...] = (
    SCOPE_CREATE_ENTRY,
    SCOPE_UPDATE_ENTRY_METADATA,
    SCOPE_ROTATE_SECRET,
    SCOPE_REQUEST_RETIREMENT,
)
SCOPE_SET = frozenset(SCOPES)


class GrantDeniedError(HubError):
    """The token is valid but lacks the maintenance scope for the requested action."""

    code = "GRANT_DENIED"


def validate_scope_names(scopes: Any) -> list[str]:
    if not isinstance(scopes, (list, tuple, set, frozenset)):
        raise ValidationError("grants must be a list of scope names")
    cleaned: list[str] = []
    for scope in scopes:
        if not isinstance(scope, str) or scope not in SCOPE_SET:
            raise ValidationError(f"Unknown grant scope: {scope!r}")
        if scope not in cleaned:
            cleaned.append(scope)
    return cleaned


@dataclass(frozen=True)
class GrantChange:
    scope: str
    granted: bool


def _default_grant_map() -> dict[str, bool]:
    return {scope: False for scope in SCOPES}


class GrantService:
    """Owner-only management of per-token grants and token-side grant checks."""

    def __init__(self, db: Database):
        self.db = db

    # ---- reads -----------------------------------------------------------
    def token_grants(self, token_id: str) -> dict[str, bool]:
        """Effective grant map for one token. Missing/revoked rows are False."""
        result = _default_grant_map()
        rows = self.db.query(
            "SELECT scope, revoked_at FROM token_grants WHERE token_id = ?", (token_id,)
        )
        for row in rows:
            scope = row["scope"]
            if scope in result:
                result[scope] = row["revoked_at"] is None
        return result

    def all_grants(self) -> dict[str, dict[str, bool]]:
        """Effective grant map for every token (used by the owner API listing)."""
        out: dict[str, dict[str, bool]] = {}
        for row in self.db.query("SELECT id FROM agent_tokens"):
            out[str(row["id"])] = _default_grant_map()
        rows = self.db.query("SELECT token_id, scope, revoked_at FROM token_grants")
        for row in rows:
            bucket = out.setdefault(str(row["token_id"]), _default_grant_map())
            scope = row["scope"]
            if scope in bucket:
                bucket[scope] = row["revoked_at"] is None
        return out

    def _token_row(self, conn: Any, token_id: str) -> Any:
        row = conn.execute(
            "SELECT id, name, revoked_at FROM agent_tokens WHERE id = ?", (token_id,)
        ).fetchone()
        if row is None:
            raise NotFoundError("Token not found")
        return row

    def token_has_scope(self, token: AgentToken, scope: str) -> bool:
        if scope not in SCOPE_SET:
            return False
        if token.revoked_at:
            return False
        row = self.db.query_one(
            "SELECT revoked_at FROM token_grants WHERE token_id = ? AND scope = ?",
            (token.id, scope),
        )
        return row is not None and row["revoked_at"] is None

    def require_scope(self, token: AgentToken, scope: str) -> None:
        if token.revoked_at:
            raise TokenError("Token has been revoked")
        if not self.token_has_scope(token, scope):
            raise GrantDeniedError(f"Token does not have the {scope} grant")

    # ---- writes ----------------------------------------------------------
    def set_grants(
        self,
        token_id: str,
        grants: dict[str, Any],
        *,
        granted_by: str = "owner",
    ) -> dict[str, bool]:
        """Grant or revoke scopes for an existing token.

        ``grants`` maps scope names to booleans; omitted scopes are left unchanged.
        Granting an already-active scope is idempotent; revoking an already-off
        scope is idempotent. Unknown scope names are rejected before any write.
        """
        if not isinstance(grants, dict) or not grants:
            raise ValidationError("At least one grant must be specified")
        clean: dict[str, bool] = {}
        for scope, value in grants.items():
            if not isinstance(scope, str) or scope not in SCOPE_SET:
                raise ValidationError(f"Unknown grant scope: {scope!r}")
            if not isinstance(value, bool):
                raise ValidationError(f"Grant value for {scope} must be true or false")
            clean[scope] = value
        now = utcnow()
        with self.db.transaction() as conn:
            row = self._token_row(conn, token_id)
            if row["revoked_at"] is not None:
                raise HubError("Revoked tokens cannot be granted scopes", code="TOKEN_REVOKED")
            for scope, enabled in clean.items():
                existing = conn.execute(
                    "SELECT revoked_at FROM token_grants WHERE token_id = ? AND scope = ?",
                    (token_id, scope),
                ).fetchone()
                if enabled:
                    if existing is None:
                        conn.execute(
                            "INSERT INTO token_grants (token_id, scope, granted_at, granted_by, "
                            "revoked_at) VALUES (?, ?, ?, ?, NULL)",
                            (token_id, scope, now, granted_by),
                        )
                    elif existing["revoked_at"] is not None:
                        conn.execute(
                            "UPDATE token_grants SET granted_at = ?, granted_by = ?, "
                            "revoked_at = NULL WHERE token_id = ? AND scope = ?",
                            (now, granted_by, token_id, scope),
                        )
                else:
                    if existing is not None and existing["revoked_at"] is None:
                        conn.execute(
                            "UPDATE token_grants SET revoked_at = ? "
                            "WHERE token_id = ? AND scope = ?",
                            (now, token_id, scope),
                        )
        return self.token_grants(token_id)

    def revoke_all(self, token_id: str) -> dict[str, bool]:
        return self.set_grants(token_id, {scope: False for scope in SCOPES})
