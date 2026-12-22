"""The "Ask me first" switch: the owner allows each agent use on the website.

An entry with the switch on is not used by any agent tool until the owner allows that
exact use. ``ApprovalService.require`` is the one gate. Every agent-facing use tool calls
it after its normal access checks and before it connects anywhere or makes a link:

    require_approval(vault, token=token, entry=entry, tool="ssh_run",
                     params={"command": command, "sudo": sudo},
                     summary=command, source_address=source_ip)

It returns when the use may go on, and raises ``ApprovalRequiredError`` or
``ApprovalRefusedError`` when it may not. Owner runs pass ``token=None`` and are never
gated.

An approval is bound by a fingerprint to one tool, entry, token and set of parameters,
and to the revision of the entry that the owner saw. It works one time. The stored
summary is for the owner's eyes: known secret values of the entry are replaced in it.
"""

from __future__ import annotations

import base64
import hashlib
import json
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import quote, quote_plus

from .activity import ActivityLog
from .db import Database
from .db import now as _now
from .errors import (
    ApprovalLimitError,
    ApprovalRefusedError,
    ApprovalRequiredError,
    ConflictError,
    HubError,
    NotFoundError,
    ValidationError,
)
from .models import AgentToken, Entry
from .operations import all_secret_strings, bool_value, redact_text
from .tokens import live_token, row_to_token, token_state
from .vault import Vault

# The switch is a plain field of the entry, like allow_writes and allow_sudo.
ASK_FIRST_FIELD = "ask_first"

PENDING_SECONDS = 10 * 60  # a request waits this long for the owner
APPROVAL_SECONDS = 5 * 60  # after Allow, the agent has this long to send the call again
REFUSAL_SECONDS = 10 * 60  # after Refuse, the same call is refused this long without asking
MAX_PENDING_PER_TOKEN = 20
SUMMARY_LIMIT = 2000
RECENT_ROWS = 50
KEPT_FINISHED_ROWS = 200

TOOLS = ("call_api", "ssh_run", "use_secret", "run_with_secret")
_CUT = " [cut]"
_OPEN = ("pending", "allowed")


@dataclass(frozen=True)
class ApprovalRequest:
    id: str
    tool: str
    entry_id: str
    entry_name: str
    entry_revision: int
    token_id: str
    token_name: str | None
    source_ip: str | None
    summary: str
    status: str  # pending | allowed | refused | used | ended
    created_at: str
    decided_at: str | None
    used_at: str | None
    ended_at: str | None
    ended_reason: str | None  # no_answer | not_used | token | entry


def needs_approval(entry: Entry) -> bool:
    """True if the owner switched "Ask me first" on. An unclear value asks."""
    try:
        return bool_value(entry, ASK_FIRST_FIELD, default=False)
    except ValidationError:
        return True


def _canonical(value: Any) -> Any:
    if value is None or isinstance(value, (str, bool, int, float)):
        return value
    if isinstance(value, bytes):
        return {"__bytes__": base64.b64encode(value).decode("ascii")}
    if isinstance(value, Mapping):
        if not all(isinstance(key, str) for key in value):
            raise ValidationError("Parameter names must be text")
        return {key: _canonical(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_canonical(item) for item in value]
    raise ValidationError("A parameter has a type that cannot be checked")


def fingerprint(tool: str, entry_id: str, token_id: str, params: Mapping[str, Any]) -> str:
    """SHA-256 over the canonical JSON of everything that changes what happens."""
    document = {
        "tool": tool,
        "entry": entry_id,
        "token": token_id,
        "params": _canonical(params),
    }
    try:
        text = json.dumps(
            document, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
        )
    except ValueError:
        raise ValidationError("A parameter has a value that cannot be checked") from None
    return hashlib.sha256(text.encode("ascii")).hexdigest()


def _summary_for_owner(summary: str, entry: Entry) -> str:
    """Replace the known secret values, drop control characters, cut to the limit."""
    secrets = all_secret_strings(entry)
    secrets += [form(value, safe="") for value in secrets for form in (quote, quote_plus)]
    text = redact_text(str(summary), secrets)
    text = "".join(ch for ch in text if ch in "\n\t" or ch.isprintable())
    if len(text) > SUMMARY_LIMIT:
        text = text[: SUMMARY_LIMIT - len(_CUT)] + _CUT
    return text


def _to_request(row: Any) -> ApprovalRequest:
    return ApprovalRequest(
        id=row["id"],
        tool=row["tool"],
        entry_id=row["entry_id"],
        entry_name=row["entry_name"],
        entry_revision=int(row["entry_revision"]),
        token_id=row["token_id"],
        token_name=row["token_name"],
        source_ip=row["source_ip"],
        summary=row["summary"],
        status=row["status"],
        created_at=row["created_at"],
        decided_at=row["decided_at"],
        used_at=row["used_at"],
        ended_at=row["ended_at"],
        ended_reason=row["ended_reason"],
    )


def _older_than(stamp: str | None, seconds: int, now: datetime) -> bool:
    if not stamp:
        return True
    try:
        return datetime.fromisoformat(stamp) + timedelta(seconds=seconds) <= now
    except ValueError:
        return True


class ApprovalService:
    """The gate for agent tools, and the owner's list and decisions."""

    def __init__(self, vault: Vault):
        self._vault = vault

    def _db(self) -> Database:
        return self._vault._require_unlocked()

    def _record(self, db: Database, action: str, outcome: str, row: Any) -> None:
        ActivityLog(db).record(
            action,
            outcome,
            token_id=row["token_id"],
            token_name=row["token_name"],
            entry_id=row["entry_id"],
            entry_name=row["entry_name"],
            source_address=row["source_ip"],
        )

    # ---- what still counts ------------------------------------------------
    @staticmethod
    def _stale_reason(conn: Any, row: Any, now: datetime) -> str | None:
        """Why an open request cannot be used any more, or None."""
        if row["status"] == "pending" and _older_than(row["created_at"], PENDING_SECONDS, now):
            return "no_answer"
        if row["status"] == "allowed" and _older_than(row["decided_at"], APPROVAL_SECONDS, now):
            return "not_used"
        token = conn.execute(
            "SELECT * FROM agent_tokens WHERE id = ?", (row["token_id"],)
        ).fetchone()
        if token is None or token_state(row_to_token(token)) != "active":
            return "token"
        entry = conn.execute(
            "SELECT state, revision FROM entries WHERE id = ?", (row["entry_id"],)
        ).fetchone()
        # A change of the switch is a change of the revision too.
        if (
            entry is None
            or entry["state"] != "active"
            or int(entry["revision"]) != int(row["entry_revision"])
        ):
            return "entry"
        return None

    def _open_rows(self, conn: Any, now: datetime) -> list[tuple[Any, str | None]]:
        rows = conn.execute(
            "SELECT * FROM approval_requests WHERE status IN ('pending', 'allowed') "
            "ORDER BY created_at, id"
        ).fetchall()
        return [(row, self._stale_reason(conn, row, now)) for row in rows]

    def _end_stale(self, db: Database, conn: Any, now: datetime) -> None:
        """Inside a transaction: end every open request that cannot be used any more."""
        for row, reason in self._open_rows(conn, now):
            if reason is None:
                continue
            done = conn.execute(
                "UPDATE approval_requests SET status = 'ended', ended_at = ?, "
                "ended_reason = ? WHERE id = ? AND status = ?",
                (now.isoformat(), reason, row["id"], row["status"]),
            )
            if done.rowcount == 1:
                self._record(db, "approval_ended", "ended", row)
        conn.execute(
            "DELETE FROM approval_requests WHERE status NOT IN ('pending', 'allowed') "
            "AND id NOT IN (SELECT id FROM approval_requests "
            "WHERE status NOT IN ('pending', 'allowed') "
            "ORDER BY created_at DESC, id LIMIT ?)",
            (KEPT_FINISHED_ROWS,),
        )

    def _sweep(self) -> None:
        """End what is stale. Writes only if there is something to end."""
        db = self._db()
        now = _now()
        with db.use() as conn:
            if not any(reason for _row, reason in self._open_rows(conn, now)):
                return
        with db.transaction() as conn:
            self._end_stale(db, conn, now)

    # ---- the gate ----------------------------------------------------------
    def require(
        self,
        *,
        token: AgentToken | None,
        entry: Entry,
        tool: str,
        params: Mapping[str, Any],
        summary: str,
        source_address: str | None = None,
    ) -> None:
        """Return if this use may go on. Raise if the owner must allow it first.

        Call it after the normal access checks and before any connection or link.
        ``token=None`` is the owner, who is never asked.
        """
        if token is None or not needs_approval(entry):
            return
        if tool not in TOOLS:
            raise ValidationError("Unknown tool for an approval")
        # The answer is raised after the transaction, so that a new request is saved.
        answer = self._check(token, entry, tool, params, summary, source_address)
        if answer is not None:
            raise answer

    def _check(
        self,
        token: AgentToken,
        entry: Entry,
        tool: str,
        params: Mapping[str, Any],
        summary: str,
        source_address: str | None,
    ) -> HubError | None:
        db = self._db()
        store = self._vault._get_entries()
        # One writer at a time, also across processes: two identical calls cannot both
        # find the same approval unused.
        with db.transaction() as conn:
            live = live_token(conn, token.id)
            fresh = store.get(entry.id, reveal_secrets=True)
            if fresh.state != "active":
                raise NotFoundError("Entry not found")
            if not needs_approval(fresh):
                return None
            now = _now()
            self._end_stale(db, conn, now)
            print_ = fingerprint(tool, fresh.id, live.id, params)
            rows = conn.execute(
                "SELECT * FROM approval_requests WHERE fingerprint = ? AND token_id = ? "
                "AND entry_id = ? AND entry_revision = ? "
                "AND status IN ('pending', 'allowed', 'refused') "
                "ORDER BY created_at DESC, id",
                (print_, live.id, fresh.id, fresh.revision),
            ).fetchall()
            for row in rows:
                if row["status"] != "allowed":
                    continue
                used = conn.execute(
                    "UPDATE approval_requests SET status = 'used', used_at = ? "
                    "WHERE id = ? AND status = 'allowed'",
                    (now.isoformat(), row["id"]),
                )
                if used.rowcount == 1:
                    self._record(db, "approval_used", "ok", row)
                    return None
            if any(row["status"] == "pending" for row in rows):
                return ApprovalRequiredError()
            if any(
                row["status"] == "refused"
                and not _older_than(row["decided_at"], REFUSAL_SECONDS, now)
                for row in rows
            ):
                return ApprovalRefusedError()
            waiting = conn.execute(
                "SELECT count(*) AS n FROM approval_requests "
                "WHERE token_id = ? AND status = 'pending'",
                (live.id,),
            ).fetchone()
            if int(waiting["n"]) >= MAX_PENDING_PER_TOKEN:
                return ApprovalLimitError()
            request_id = str(uuid.uuid4())
            conn.execute(
                "INSERT INTO approval_requests (id, fingerprint, tool, entry_id, entry_name, "
                "entry_revision, token_id, token_name, source_ip, summary, status, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)",
                (
                    request_id,
                    print_,
                    tool,
                    fresh.id,
                    fresh.name,
                    fresh.revision,
                    live.id,
                    live.name,
                    source_address,
                    _summary_for_owner(summary, fresh),
                    now.isoformat(),
                ),
            )
            made = conn.execute(
                "SELECT * FROM approval_requests WHERE id = ?", (request_id,)
            ).fetchone()
            self._record(db, "approval_requested", "ok", made)
            return ApprovalRequiredError()

    # ---- the owner ---------------------------------------------------------
    def count_waiting(self) -> int:
        """How many requests wait now. Reads only, for the top bar of every page."""
        with self._db().use() as conn:
            return sum(
                1
                for row, reason in self._open_rows(conn, _now())
                if row["status"] == "pending" and reason is None
            )

    def waiting(self) -> list[ApprovalRequest]:
        """The requests that wait for the owner, oldest first."""
        self._sweep()
        rows = self._db().query(
            "SELECT * FROM approval_requests WHERE status = 'pending' ORDER BY created_at, id"
        )
        return [_to_request(row) for row in rows]

    def recent(self, *, limit: int = RECENT_ROWS) -> list[ApprovalRequest]:
        """The last decided or ended requests, newest first."""
        self._sweep()
        rows = self._db().query(
            "SELECT * FROM approval_requests WHERE status != 'pending' "
            "ORDER BY COALESCE(ended_at, used_at, decided_at, created_at) DESC, id LIMIT ?",
            (limit,),
        )
        return [_to_request(row) for row in rows]

    def decide(self, request_id: str, *, allow: bool) -> ApprovalRequest:
        """Owner action: allow the waiting request once, or refuse it."""
        if not isinstance(allow, bool):
            raise ValidationError("allow must be true or false")
        self._sweep()
        db = self._db()
        with db.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM approval_requests WHERE id = ?", (request_id,)
            ).fetchone()
            if row is None:
                raise NotFoundError("Request not found")
            now = _now()
            if row["status"] != "pending" or self._stale_reason(conn, row, now) is not None:
                raise ConflictError(
                    "This request has ended or you already decided it. If the agent "
                    "still needs it, it asks again.",
                    details={"status": row["status"]},
                )
            changed = conn.execute(
                "UPDATE approval_requests SET status = ?, decided_at = ? "
                "WHERE id = ? AND status = 'pending'",
                ("allowed" if allow else "refused", now.isoformat(), request_id),
            )
            if changed.rowcount != 1:
                raise ConflictError("This request has ended or you already decided it.")
            self._record(db, "approval_allowed" if allow else "approval_refused", "ok", row)
            return _to_request(
                conn.execute(
                    "SELECT * FROM approval_requests WHERE id = ?", (request_id,)
                ).fetchone()
            )


def require_approval(
    vault: Vault,
    *,
    token: AgentToken | None,
    entry: Entry,
    tool: str,
    params: Mapping[str, Any],
    summary: str,
    source_address: str | None = None,
) -> None:
    """The gate as one call. See ``ApprovalService.require``."""
    ApprovalService(vault).require(
        token=token,
        entry=entry,
        tool=tool,
        params=params,
        summary=summary,
        source_address=source_address,
    )
