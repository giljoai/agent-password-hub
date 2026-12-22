"""Append-only activity log that never stores secret values or payloads."""

from __future__ import annotations

from datetime import timedelta

from .db import Database, now, utcnow
from .errors import ValidationError
from .models import ActivityEvent

ACTIONS = {
    "search",
    "get",
    "call_api",
    "ssh_run",
    "test_connection",
    "ssh_key_generated",
    "ssh_key_imported",
    "host_key_accepted",
    "link_issued",
    "link_redeemed",
    "link_refused",
    "entry_created",
    "entry_updated",
    "entry_retired",
    "entry_deleted",  # a retired entry was deleted for good
    "version_restored",
    "token_created",
    "token_revoked",
    "token_end_changed",
    "token_renamed",
    "token_entries_changed",
    "token_expired",  # an ended token was refused
    "import",
    "backup",
    "automatic_backup",
    "restore",
    "unlock",
    "recovery",
    # Scoped maintenance (all outcomes are identifiers/outcome only)
    "grant_updated",
    "create_entry",
    "update_entry_metadata",
    "rotate_secret",
    "deposit_issued",
    "deposit_redeemed",
    "deposit_refused",
    "retirement_requested",
    "retirement_approved",
    "retirement_rejected",
    # "Ask me first": identifiers and the outcome only, never the command or request
    "approval_requested",
    "approval_allowed",
    "approval_refused",
    "approval_used",
    "approval_ended",
}


class ActivityLog:
    def __init__(self, db: Database):
        self.db = db

    def record(
        self,
        action: str,
        outcome: str,
        *,
        token_id: str | None = None,
        token_name: str | None = None,
        entry_id: str | None = None,
        entry_name: str | None = None,
        field: str | None = None,
        source_address: str | None = None,
    ) -> int:
        if action not in ACTIONS:
            raise ValidationError(f"Unknown activity action: {action}")
        # Deliberate: this API accepts only identifiers and labels, never values,
        # commands, request bodies or output. Callers cannot pass secret material.
        with self.db.transaction() as conn:
            cur = conn.execute(
                """INSERT INTO activity (occurred_at, token_id, token_name, entry_id, entry_name,
                   field, action, outcome, source_address) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    utcnow(),
                    token_id,
                    token_name,
                    entry_id,
                    entry_name,
                    field,
                    action,
                    outcome,
                    source_address,
                ),
            )
            return int(cur.lastrowid)

    def refused_ended_token_lately(self, token_id: str) -> bool:
        """True if the last hour has a record. A later one is from before a clock change."""
        end = now()
        return self.db.query_one(
            "SELECT 1 FROM activity WHERE action = 'token_expired' AND token_id = ? "
            "AND occurred_at > ? AND occurred_at <= ?",
            (token_id, (end - timedelta(hours=1)).isoformat(), end.isoformat()),
        ) is not None

    def list(self, *, limit: int = 200) -> list[ActivityEvent]:
        rows = self.db.query("SELECT * FROM activity ORDER BY id DESC LIMIT ?", (limit,))
        return [
            ActivityEvent(
                id=int(r["id"]),
                occurred_at=r["occurred_at"],
                token_id=r["token_id"],
                token_name=r["token_name"],
                entry_id=r["entry_id"],
                entry_name=r["entry_name"],
                field=r["field"],
                action=r["action"],
                outcome=r["outcome"],
                source_address=r["source_address"],
            )
            for r in rows
        ]
