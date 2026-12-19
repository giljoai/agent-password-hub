"""Agent bearer tokens: hashed at rest, optionally limited to chosen entries."""

from __future__ import annotations

import json
import os
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from . import crypto
from .db import Database, utcnow
from .entries import is_owner_only_entry
from .errors import NotFoundError, TokenError, ValidationError
from .grants import (
    SCOPE_CREATE_ENTRY,
    SCOPES,
    GrantService,
    validate_scope_names,
)
from .models import (
    ENTRY_SCOPE_ALL_ACTIVE,
    ENTRY_SCOPE_SELECTED_ONLY,
    ENTRY_SCOPES,
    AgentToken,
    Entry,
)

ANONYMOUS_TOKEN_ID = "00000000-0000-0000-0000-000000000000"
ANONYMOUS_TOKEN_NAME = "insecure-lan"


def insecure_mcp_enabled() -> bool:
    value = os.environ.get("GPH_INSECURE_MCP", "").strip().lower()
    return value in {"1", "true", "yes", "on"}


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
    token_revoked_at: str | None,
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
    token_live = token_revoked_at is None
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


def decision_from_rows(conn: Any, token_row: Any, entry_row: Any) -> AccessDecision:
    """Build the authoritative decision from fresh database rows inside a transaction."""
    grants = {scope: False for scope in SCOPES}
    for grow in conn.execute(
        "SELECT scope, revoked_at FROM token_grants WHERE token_id = ?",
        (token_row["id"],),
    ).fetchall():
        scope = grow["scope"]
        if scope in grants:
            grants[scope] = grow["revoked_at"] is None
    entry_limit = (
        json.loads(token_row["entry_limit"]) if token_row["entry_limit"] else None
    )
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
        token_id=token_row["id"],
        token_revoked_at=token_row["revoked_at"],
        token_entry_limit=entry_limit,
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
        token_revoked_at=token.revoked_at,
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


class TokenStore:
    def __init__(self, db: Database):
        self.db = db

    def _row_to_token(self, row: Any) -> AgentToken:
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
        )

    def create(
        self,
        name: str,
        *,
        entry_scope: str | None = None,
        entry_limit: list[str] | None = None,
        grants: Sequence[str] | None = None,
        client_name: str | None = None,
    ) -> tuple[AgentToken, str]:
        if not isinstance(name, str) or not name.strip():
            raise ValidationError("Token name is required")
        submitted_limit: list[str] | None
        if entry_limit is None:
            submitted_limit = None
        else:
            if isinstance(entry_limit, (str, bytes)) or not isinstance(entry_limit, (list, tuple)):
                raise ValidationError("entry_limit must contain entry ids")
            if not all(isinstance(e, str) and e for e in entry_limit):
                raise ValidationError("entry_limit must contain entry ids")
            submitted_limit = list(entry_limit)
        if entry_scope is not None and entry_scope not in ENTRY_SCOPES:
            raise ValidationError("entry_scope must be selected_only or all_active")
        persisted_limit: list[str] | None
        if entry_scope == ENTRY_SCOPE_ALL_ACTIVE:
            if submitted_limit:
                raise ValidationError(
                    "all_active entry_scope cannot be combined with a non-empty entry_limit"
                )
            persisted_limit = None
        elif entry_scope in (None, ENTRY_SCOPE_SELECTED_ONLY):
            # Restrictive default: omitted scope and omitted/null/empty limit
            # select no entries. Existing non-empty caller lists stay selected_only.
            persisted_limit = submitted_limit if submitted_limit else []
        else:  # pragma: no cover - guarded by the ENTRY_SCOPES check above
            raise ValidationError("entry_scope must be selected_only or all_active")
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
        now = utcnow()
        with self.db.transaction() as conn:
            conn.execute(
                """INSERT INTO agent_tokens
                   (id, name, token_hash, entry_limit, created_at, client_name)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (
                    token_id,
                    name,
                    crypto.hash_token(token),
                    json.dumps(persisted_limit) if persisted_limit is not None else None,
                    now,
                    client_name,
                ),
            )
            for scope in granted_scopes:
                conn.execute(
                    "INSERT INTO token_grants (token_id, scope, granted_at, granted_by, "
                    "revoked_at) VALUES (?, ?, ?, 'owner', NULL)",
                    (token_id, scope, now),
                )
        created = self.db.query_one("SELECT * FROM agent_tokens WHERE id = ?", (token_id,))
        return self._with_grants(self._row_to_token(created)), token

    def _with_grants(self, token: AgentToken) -> AgentToken:
        token.grants = GrantService(self.db).token_grants(token.id)
        return token

    def list(self) -> list[AgentToken]:
        rows = self.db.query("SELECT * FROM agent_tokens ORDER BY created_at")
        tokens = [self._row_to_token(r) for r in rows]
        all_grants = GrantService(self.db).all_grants()
        for token in tokens:
            token.grants = all_grants.get(token.id, {scope: False for scope in SCOPES})
        return tokens

    def get(self, token_id: str) -> AgentToken:
        row = self.db.query_one("SELECT * FROM agent_tokens WHERE id = ?", (token_id,))
        if not row:
            raise NotFoundError("Token not found")
        return self._with_grants(self._row_to_token(row))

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

    def ensure_anonymous(self) -> AgentToken:
        row = self.db.query_one("SELECT * FROM agent_tokens WHERE id = ?", (ANONYMOUS_TOKEN_ID,))
        if not row:
            with self.db.transaction() as conn:
                conn.execute(
                    """INSERT INTO agent_tokens (id, name, token_hash, entry_limit, created_at)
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
        return self._row_to_token(row)

    def authenticate(self, raw_token: str) -> AgentToken:
        if not raw_token:
            raise TokenError("Invalid token")
        token_hash = crypto.hash_token(raw_token)
        row = self.db.query_one("SELECT * FROM agent_tokens WHERE token_hash = ?", (token_hash,))
        if not row:
            raise TokenError("Invalid token")
        token = self._row_to_token(row)
        if token.revoked_at:
            raise TokenError("Token has been revoked")
        return self._with_grants(token)

    def can_access_entry(self, token: AgentToken, entry: Entry) -> bool:
        show = is_owner_only_entry(entry.type, entry.allowed_modes) and owner_discovery_enabled(
            self.db.conn
        )
        return entry_access_decision(token, entry, show_owner_only_metadata=show).discover

    def record_use(self, token_id: str, *, entry_id: str | None = None) -> None:
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE agent_tokens SET last_used_at = ?, "
                "last_used_entry = COALESCE(?, last_used_entry) WHERE id = ?",
                (utcnow(), entry_id, token_id),
            )
