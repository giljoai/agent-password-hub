"""Agent bearer tokens: hashed at rest, optionally limited to chosen entries."""

from __future__ import annotations

import json
import os
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from . import crypto
from .db import Database, now, utcnow
from .entries import is_owner_only_entry
from .errors import HubError, NotFoundError, TokenEndedError, TokenError, ValidationError
from .grants import (
    SCOPE_CREATE_ENTRY,
    SCOPES,
    GrantDeniedError,
    GrantService,
    validate_scope_names,
)
from .models import (
    ENTRY_SCOPE_ALL_ACTIVE,
    ENTRY_SCOPES,
    AgentToken,
    Entry,
)

ANONYMOUS_TOKEN_ID = "00000000-0000-0000-0000-000000000000"
ANONYMOUS_TOKEN_NAME = "insecure-lan"

# The only choices for the end of a token, besides never.
TOKEN_DAYS = (30, 90)
ENDS_SOON = timedelta(days=7)


def insecure_mcp_enabled() -> bool:
    value = os.environ.get("GPH_INSECURE_MCP", "").strip().lower()
    return value in {"1", "true", "yes", "on"}


def _time_left(token: AgentToken) -> timedelta | None:
    """None without an end. An end that cannot be read counts as passed."""
    if token.expires_at is None:
        return None
    try:
        end = datetime.fromisoformat(token.expires_at)
    except ValueError:
        return timedelta(0)
    return (end if end.tzinfo else end.replace(tzinfo=UTC)) - now()


def token_state(token: AgentToken) -> str:
    """The one rule for a token: ``active``, ``expired`` or ``revoked``.

    A token has ended when now is equal to or later than its end.
    """
    if token.revoked_at is not None:
        return "revoked"
    left = _time_left(token)
    return "active" if left is None or left > timedelta(0) else "expired"


def ends_soon(token: AgentToken) -> bool:
    left = _time_left(token)
    return left is not None and left <= ENDS_SOON and token_state(token) == "active"


def require_live(token: AgentToken) -> None:
    """The one refusal of a token that does not work any more."""
    state = token_state(token)
    if state == "revoked":
        raise TokenError("Token has been revoked")
    if state == "expired":
        raise TokenEndedError(token.id)


def live_token(conn: Any, token_id: str, scope: str | None = None) -> AgentToken:
    """Read the token now and refuse it unless it works and, if given, has the scope."""
    row = conn.execute("SELECT * FROM agent_tokens WHERE id = ?", (token_id,)).fetchone()
    if row is None:
        raise TokenError("Invalid token")
    token = row_to_token(row)
    require_live(token)
    if scope is not None:
        grant = conn.execute(
            "SELECT revoked_at FROM token_grants WHERE token_id = ? AND scope = ?",
            (token_id, scope),
        ).fetchone()
        if grant is None or grant["revoked_at"] is not None:
            raise GrantDeniedError(f"Token does not have the {scope} grant")
    return token


def row_to_token(row: Any) -> AgentToken:
    return AgentToken(
        id=row["id"],
        name=row["name"],
        token_hash=row["token_hash"],
        entry_limit=json.loads(row["entry_limit"]) if row["entry_limit"] else None,
        created_at=row["created_at"],
        revoked_at=row["revoked_at"],
        last_used_at=row["last_used_at"],
        last_used_entry=row["last_used_entry"],
        client_name=row["client_name"],
        expires_at=row["expires_at"],
    )


def _end_after(days: int | None, start: datetime) -> str | None:
    if days is None:
        return None
    if type(days) is not int or days not in TOKEN_DAYS:
        raise ValidationError("Choose 30 days, 90 days or Never as the end of the token")
    return (start + timedelta(days=days)).isoformat()


@dataclass(frozen=True)
class AccessDecision:
    """One authoritative token/entry access decision.

    Both the owner preview and the runtime enforcement paths (discovery, hub,
    fetch, scoped maintenance, fetch redemption and retirement approval) use
    this decision; there is no separate preview-only policy.
    """

    token_live: bool
    entry_active: bool
    in_scope: bool
    non_owner_only: bool
    discover: bool
    hub: bool
    fetch: bool
    grants: dict[str, dict[str, bool | None]]

    def as_preview(self) -> dict[str, Any]:
        """Public preview shape: booleans only, never a bearer, value or hash."""
        return {
            "discover": self.discover,
            "hub": self.hub,
            "fetch": self.fetch,
            "grants": {
                scope: {
                    "granted": bool(flags["granted"]),
                    "applicable": flags["applicable"],
                }
                for scope, flags in self.grants.items()
            },
        }


def _reciprocal_scope_allows(
    *,
    token_id: str,
    token_entry_limit: list[str] | None,
    entry_id: str,
    entry_allowed_token_ids: list[str] | None,
) -> bool:
    if token_entry_limit is not None and entry_id not in token_entry_limit:
        return False
    if token_id == ANONYMOUS_TOKEN_ID:
        # Insecure-LAN fallback preserves access to unrestricted legacy entries
        # but never bypasses an explicit entry restriction (allowed_token_ids).
        return entry_allowed_token_ids is None
    if entry_allowed_token_ids is None:
        return True
    return token_id in entry_allowed_token_ids


def decide_entry_access(
    *,
    token_id: str,
    token_live: bool,
    token_entry_limit: list[str] | None,
    grants: dict[str, bool] | None,
    entry_id: str,
    entry_type: str,
    entry_state: str,
    entry_allowed_token_ids: list[str] | None,
    entry_allowed_modes: set[str],
    show_owner_only_metadata: bool = False,
) -> AccessDecision:
    """Evaluate the reciprocal token/entry scope and maintenance grants."""
    entry_active = entry_state == "active"
    non_owner_only = not is_owner_only_entry(entry_type, entry_allowed_modes)
    in_scope = (
        token_live
        and entry_active
        and _reciprocal_scope_allows(
            token_id=token_id,
            token_entry_limit=token_entry_limit,
            entry_id=entry_id,
            entry_allowed_token_ids=entry_allowed_token_ids,
        )
    )
    grant_map = grants or {}
    grant_flags: dict[str, dict[str, bool | None]] = {}
    for scope in SCOPES:
        granted = bool(grant_map.get(scope, False))
        if scope == SCOPE_CREATE_ENTRY:
            # Targetless: it creates a new entry rather than acting on this one.
            grant_flags[scope] = {"granted": granted, "applicable": None}
        else:
            grant_flags[scope] = {
                "granted": granted,
                "applicable": granted and in_scope and non_owner_only,
            }
    return AccessDecision(
        token_live=token_live,
        entry_active=entry_active,
        in_scope=in_scope,
        non_owner_only=non_owner_only,
        discover=in_scope and (non_owner_only or show_owner_only_metadata),
        hub=in_scope and non_owner_only and "hub" in entry_allowed_modes,
        fetch=in_scope and non_owner_only and "fetch" in entry_allowed_modes,
        grants=grant_flags,
    )


def decision_from_rows(conn: Any, token: AgentToken, entry_row: Any) -> AccessDecision:
    """Build the authoritative decision from fresh database rows inside a transaction."""
    grants = {scope: False for scope in SCOPES}
    for grow in conn.execute(
        "SELECT scope, revoked_at FROM token_grants WHERE token_id = ?",
        (token.id,),
    ).fetchall():
        scope = grow["scope"]
        if scope in grants:
            grants[scope] = grow["revoked_at"] is None
    allowed_token_ids = (
        json.loads(entry_row["allowed_token_ids"])
        if entry_row["allowed_token_ids"]
        else None
    )
    allowed_modes = {
        name for name, enabled in json.loads(entry_row["allowed_modes"]).items() if enabled
    }
    return decide_entry_access(
        show_owner_only_metadata=owner_discovery_enabled(conn),
        token_id=token.id,
        token_live=token_state(token) == "active",
        token_entry_limit=token.entry_limit,
        grants=grants,
        entry_id=entry_row["id"],
        entry_type=entry_row["type"],
        entry_state=entry_row["state"],
        entry_allowed_token_ids=allowed_token_ids,
        entry_allowed_modes=allowed_modes,
    )


def owner_discovery_enabled(conn: Any) -> bool:
    row = conn.execute("SELECT show_owner_only_metadata FROM settings WHERE id = 1").fetchone()
    return row is not None and row[0] == 1


def entry_access_decision(
    token: AgentToken, entry: Entry, *, show_owner_only_metadata: bool = False
) -> AccessDecision:
    """Authoritative decision for an in-memory token/entry pair."""
    return decide_entry_access(
        token_id=token.id,
        token_live=token_state(token) == "active",
        token_entry_limit=token.entry_limit,
        grants=token.grants,
        entry_id=entry.id,
        entry_type=entry.type,
        entry_state=entry.state,
        entry_allowed_token_ids=entry.allowed_token_ids,
        entry_allowed_modes=entry.allowed_modes,
        show_owner_only_metadata=show_owner_only_metadata,
    )


def access_preview(
    token: AgentToken, entry: Entry, *, show_owner_only_metadata: bool = False
) -> dict[str, Any]:
    """Pure metadata-only preview of what this token can do with this entry."""
    return entry_access_decision(
        token, entry, show_owner_only_metadata=show_owner_only_metadata
    ).as_preview()


def _limit_to_store(entry_scope: str | None, entry_limit: Any) -> list[str] | None:
    """The entry list to save. None means every active entry, also later ones."""
    submitted_limit: list[str] | None
    if entry_limit is None:
        submitted_limit = None
    else:
        if isinstance(entry_limit, (str, bytes)) or not isinstance(entry_limit, (list, tuple)):
            raise ValidationError("entry_limit must contain entry ids")
        if not all(isinstance(e, str) and e for e in entry_limit):
            raise ValidationError("entry_limit must contain entry ids")
        submitted_limit = [*entry_limit]
    if entry_scope is not None and entry_scope not in ENTRY_SCOPES:
        raise ValidationError("entry_scope must be selected_only or all_active")
    if entry_scope == ENTRY_SCOPE_ALL_ACTIVE:
        if submitted_limit:
            raise ValidationError(
                "all_active entry_scope cannot be combined with a non-empty entry_limit"
            )
        return None
    # Restrictive default: omitted scope and omitted/null/empty limit
    # select no entries. Existing non-empty caller lists stay selected_only.
    return submitted_limit if submitted_limit else []


class TokenStore:
    def __init__(self, db: Database):
        self.db = db

    def create(
        self,
        name: str,
        *,
        entry_scope: str | None = None,
        entry_limit: list[str] | None = None,
        grants: Sequence[str] | None = None,
        client_name: str | None = None,
        expires_in_days: int | None = None,
    ) -> tuple[AgentToken, str]:
        if not isinstance(name, str) or not name.strip():
            raise ValidationError("Token name is required")
        persisted_limit = _limit_to_store(entry_scope, entry_limit)
        granted_scopes: list[str] = []
        if grants is not None:
            # Every maintenance scope is off unless the owner explicitly grants it.
            # Duplicates are rejected rather than silently collapsed.
            if not isinstance(grants, (list, tuple)):
                raise ValidationError("grants must be a list of scope names")
            if len(set(grants)) != len(grants):
                raise ValidationError("grants must not repeat a scope")
            granted_scopes = validate_scope_names(list(grants))
        token = crypto.generate_token()
        token_id = str(uuid.uuid4())
        start = now()
        created_at = start.isoformat()
        expires_at = _end_after(expires_in_days, start)
        with self.db.transaction() as conn:
            conn.execute(
                """INSERT INTO agent_tokens
                   (id, name, token_hash, entry_limit, created_at, client_name, expires_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    token_id,
                    name,
                    crypto.hash_token(token),
                    json.dumps(persisted_limit) if persisted_limit is not None else None,
                    created_at,
                    client_name,
                    expires_at,
                ),
            )
            for scope in granted_scopes:
                conn.execute(
                    "INSERT INTO token_grants (token_id, scope, granted_at, granted_by, "
                    "revoked_at) VALUES (?, ?, ?, 'owner', NULL)",
                    (token_id, scope, created_at),
                )
        created = self.db.query_one("SELECT * FROM agent_tokens WHERE id = ?", (token_id,))
        return self._with_grants(row_to_token(created)), token

    def _with_grants(self, token: AgentToken) -> AgentToken:
        token.grants = GrantService(self.db).token_grants(token.id)
        return token

    def list(self) -> list[AgentToken]:
        rows = self.db.query("SELECT * FROM agent_tokens ORDER BY created_at")
        tokens = [row_to_token(r) for r in rows]
        all_grants = GrantService(self.db).all_grants()
        for token in tokens:
            token.grants = all_grants.get(token.id, {scope: False for scope in SCOPES})
        return tokens

    def get(self, token_id: str) -> AgentToken:
        row = self.db.query_one("SELECT * FROM agent_tokens WHERE id = ?", (token_id,))
        if not row:
            raise NotFoundError("Token not found")
        return self._with_grants(row_to_token(row))

    def revoke(self, token_id: str) -> AgentToken:
        row = self.db.query_one("SELECT * FROM agent_tokens WHERE id = ?", (token_id,))
        if not row:
            raise NotFoundError("Token not found")
        if not row["revoked_at"]:
            with self.db.transaction() as conn:
                conn.execute(
                    "UPDATE agent_tokens SET revoked_at = ? WHERE id = ?", (utcnow(), token_id)
                )
        return self.get(token_id)

    def rename(self, token_id: str, name: str) -> AgentToken:
        """Change the owner's name for a token. The token value stays the same."""
        if not isinstance(name, str) or not name.strip():
            raise ValidationError("Token name is required")
        if token_id == ANONYMOUS_TOKEN_ID:
            raise ValidationError("The token of the insecure developer mode keeps its name")
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE agent_tokens SET name = ? WHERE id = ?", (name.strip(), token_id)
            )
            return self.get(token_id)

    def set_entries(
        self, token_id: str, *, entry_scope: str | None, entry_limit: Sequence[str] | None
    ) -> AgentToken:
        """Change which entries a token can use. The token value stays the same."""
        persisted_limit = _limit_to_store(entry_scope, entry_limit)
        if token_id == ANONYMOUS_TOKEN_ID:
            raise ValidationError("The token of the insecure developer mode keeps its entries")
        with self.db.transaction() as conn:
            changed = conn.execute(
                "UPDATE agent_tokens SET entry_limit = ? WHERE id = ? AND revoked_at IS NULL",
                (json.dumps(persisted_limit) if persisted_limit is not None else None, token_id),
            ).rowcount
            token = self.get(token_id)
            if not changed:
                raise HubError(
                    "A revoked token cannot change. Create a new token.", code="TOKEN_REVOKED"
                )
            if persisted_limit is not None:
                # A one-time link for an entry that left the list must not work later.
                marks = ",".join("?" for _ in persisted_limit)
                conn.execute(
                    "DELETE FROM fetch_links WHERE token_id = ? AND used_at IS NULL"
                    + (f" AND entry_id NOT IN ({marks})" if persisted_limit else ""),
                    (token_id, *persisted_limit),
                )
        return token

    def set_end(self, token_id: str, expires_in_days: int | None) -> AgentToken:
        """Set a new end, counted from now. The token value stays the same."""
        expires_at = _end_after(expires_in_days, now())
        if expires_at and token_id == ANONYMOUS_TOKEN_ID:
            raise ValidationError("The token of the insecure developer mode never ends")
        with self.db.transaction() as conn:
            changed = conn.execute(
                "UPDATE agent_tokens SET expires_at = ? WHERE id = ? AND revoked_at IS NULL",
                (expires_at, token_id),
            ).rowcount
            token = self.get(token_id)
            if not changed:
                raise HubError(
                    "A revoked token cannot come back. Create a new token.", code="TOKEN_REVOKED"
                )
        return token

    def ensure_anonymous(self) -> AgentToken:
        row = self.db.query_one("SELECT * FROM agent_tokens WHERE id = ?", (ANONYMOUS_TOKEN_ID,))
        if not row:
            with self.db.transaction() as conn:
                conn.execute(
                    """INSERT OR IGNORE INTO agent_tokens (id, name, token_hash, entry_limit,
                       created_at)
                       VALUES (?, ?, ?, NULL, ?)""",
                    (
                        ANONYMOUS_TOKEN_ID,
                        ANONYMOUS_TOKEN_NAME,
                        "!insecure-mcp-anonymous!",
                        utcnow(),
                    ),
                )
            row = self.db.query_one(
                "SELECT * FROM agent_tokens WHERE id = ?", (ANONYMOUS_TOKEN_ID,)
            )
        return row_to_token(row)

    def authenticate(self, raw_token: str) -> AgentToken:
        if not raw_token:
            raise TokenError("Invalid token")
        token_hash = crypto.hash_token(raw_token)
        row = self.db.query_one("SELECT * FROM agent_tokens WHERE token_hash = ?", (token_hash,))
        if not row:
            raise TokenError("Invalid token")
        token = row_to_token(row)
        require_live(token)
        return self._with_grants(token)

    def can_access_entry(self, token: AgentToken, entry: Entry) -> bool:
        show = False
        if is_owner_only_entry(entry.type, entry.allowed_modes):
            with self.db.use() as conn:
                show = owner_discovery_enabled(conn)
        return entry_access_decision(token, entry, show_owner_only_metadata=show).discover

    def record_use(self, token_id: str, *, entry_id: str | None = None) -> None:
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE agent_tokens SET last_used_at = ?, "
                "last_used_entry = COALESCE(?, last_used_entry) WHERE id = ?",
                (utcnow(), entry_id, token_id),
            )
