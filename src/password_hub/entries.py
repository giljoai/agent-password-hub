"""Entry storage: typed entries, fields, secret versions and optimistic concurrency."""

from __future__ import annotations

import json
import uuid
from typing import Any

from .db import Database, utcnow
from .errors import ConflictError, DuplicateNameError, NotFoundError, ValidationError
from .models import Entry, Field, FieldVersion
from .types import get_type

MAX_VALUE_BYTES = 1_048_576
MAX_VERSIONS = 10
VALID_MODES = {"hub", "fetch", "owner_only"}
VALID_ENVIRONMENTS = {"production", "sandbox", "test", "lab"}
VALID_FIELD_KINDS = {"secret", "plain"}
OWNER_ONLY_TYPES = frozenset(
    {"website_login", "sudo_linux_admin", "recovery_codes", "secure_note"}
)


def is_owner_only_entry(entry_type: str, allowed_modes: Any) -> bool:
    """Authoritative owner-only check shared by access decisions and maintenance."""
    if entry_type in OWNER_ONLY_TYPES:
        return True
    if isinstance(allowed_modes, str):
        try:
            allowed_modes = json.loads(allowed_modes)
        except (TypeError, ValueError):
            return False
    if isinstance(allowed_modes, dict):
        return bool(allowed_modes.get("owner_only"))
    if isinstance(allowed_modes, (set, frozenset, list, tuple)):
        return "owner_only" in allowed_modes
    return False


def revision_conflict(expected: int, actual: int) -> ConflictError:
    """Structured stale-revision error using the server-read current revision."""
    return ConflictError(
        f"wrong revision: the current revision is {actual}",
        details={"expected": expected, "actual": actual},
    )


def read_revision_conflict(conn: Any, entry_id: str, expected: int) -> ConflictError:
    """Conflict for a guarded UPDATE that matched no row.

    When the row still exists with a revision different from ``expected`` this is
    a real revision mismatch and reports the server-read actual revision; a
    missing row or an unexplained rowcount miss keeps the generic conflict text.
    """
    row = conn.execute("SELECT revision FROM entries WHERE id = ?", (entry_id,)).fetchone()
    if row is not None:
        actual = int(row["revision"])
        if actual != expected:
            return revision_conflict(expected, actual)
    return ConflictError("Entry update conflicted; reload and try again")


def name_key(name: str) -> str:
    return name.casefold()


def default_modes_for_type(type_name: str) -> set[str]:
    spec = get_type(type_name)
    modes = {k for k, v in spec.default_modes.items() if v}
    if not modes:
        return {"owner_only"}
    return modes


def validate_modes(modes: set[str], *, entry_type: str | None = None) -> set[str]:
    if not modes:
        raise ValidationError("At least one use mode is required")
    unknown = modes - VALID_MODES
    if unknown:
        raise ValidationError(f"Unknown use modes: {sorted(unknown)}")
    if "owner_only" in modes and len(modes) > 1:
        raise ValidationError("owner_only cannot be combined with other modes")
    if (
        entry_type is not None
        and default_modes_for_type(entry_type) == {"owner_only"}
        and modes != {"owner_only"}
    ):
        raise ValidationError(
            f"{entry_type} entries are owner_only in v1 and cannot use agent modes"
        )
    return set(modes)


def validate_value(value: str | bytes) -> str | bytes:
    """Validate a field value: text or arbitrary bytes, at most 1 MB."""
    if isinstance(value, str):
        encoded = value.encode("utf-8")
        if len(encoded) > MAX_VALUE_BYTES:
            raise ValidationError("Field value exceeds the 1 MB limit")
        return value
    if isinstance(value, bytes):
        if len(value) > MAX_VALUE_BYTES:
            raise ValidationError("Field value exceeds the 1 MB limit")
        return value
    raise ValidationError("Field values must be text or bytes")


def _is_empty_value(value: Any) -> bool:
    return value is None or value == "" or value == b""


def _is_unique_name_violation(exc: Exception) -> bool:
    text = str(exc).lower()
    return "unique" in text and "name_ci" in text


def _validate_allowed_token_ids(allowed_token_ids: list[str] | None) -> None:
    if allowed_token_ids is not None and not all(
        isinstance(t, str) and t for t in allowed_token_ids
    ):
        raise ValidationError("allowed_token_ids must contain token ids")


class EntryStore:
    def __init__(self, db: Database):
        self.db = db

    # ---- reads -----------------------------------------------------------
    def _row_to_entry(self, row: Any, *, with_values: bool, reveal_secrets: bool) -> Entry:
        fields_rows = self.db.query(
            "SELECT * FROM fields WHERE entry_id = ? ORDER BY position, label", (row["id"],)
        )
        fields: list[Field] = []
        for f in fields_rows:
            raw_value = f["value"]
            has_value = raw_value is not None and raw_value not in ("", b"")
            value: str | bytes | None
            if f["kind"] == "secret":
                value = raw_value if (with_values and reveal_secrets) else None
            else:
                value = raw_value if with_values else None
            versions: list[FieldVersion] = []
            if f["kind"] == "secret" and with_values and reveal_secrets:
                vrows = self.db.query(
                    "SELECT version, value, created_at FROM field_versions "
                    "WHERE field_id = ? ORDER BY version DESC",
                    (f["id"],),
                )
                versions = [
                    FieldVersion(int(v["version"]), v["value"], v["created_at"]) for v in vrows
                ]
            fields.append(
                Field(
                    id=f["id"],
                    label=f["label"],
                    description=f["description"],
                    kind=f["kind"],
                    value=value,
                    has_value=has_value,
                    versions=versions,
                )
            )
        modes = {k for k, v in json.loads(row["allowed_modes"]).items() if v}
        allowed_tokens = row["allowed_token_ids"]
        return Entry(
            id=row["id"],
            name=row["name"],
            aliases=json.loads(row["aliases"]),
            type=row["type"],
            description=row["description"],
            usage_notes=row["usage_notes"],
            environment=row["environment"],
            allowed_modes=modes,
            state=row["state"],
            revision=int(row["revision"]),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            last_used_at=row["last_used_at"],
            last_used_by_token=row["last_used_by_token"],
            fields=fields,
            allowed_token_ids=json.loads(allowed_tokens) if allowed_tokens else None,
        )

    def get(self, entry_id: str, *, reveal_secrets: bool = False) -> Entry:
        row = self.db.query_one("SELECT * FROM entries WHERE id = ?", (entry_id,))
        if not row:
            raise NotFoundError("Entry not found")
        return self._row_to_entry(row, with_values=True, reveal_secrets=reveal_secrets)

    def get_by_name(self, name: str, *, reveal_secrets: bool = False) -> Entry:
        row = self.db.query_one("SELECT * FROM entries WHERE name_ci = ?", (name_key(name),))
        if not row:
            raise NotFoundError("Entry not found")
        return self._row_to_entry(row, with_values=True, reveal_secrets=reveal_secrets)

    def list_entries(
        self, *, include_retired: bool = False, reveal_secrets: bool = False
    ) -> list[Entry]:
        sql = "SELECT * FROM entries"
        if not include_retired:
            sql += " WHERE state = 'active'"
        sql += " ORDER BY name_ci"
        rows = self.db.query(sql)
        return [
            self._row_to_entry(r, with_values=True, reveal_secrets=reveal_secrets) for r in rows
        ]

    # ---- writes ----------------------------------------------------------
    def create(
        self,
        *,
        name: str,
        entry_type: str,
        fields: list[dict[str, Any]],
        aliases: list[str] | None = None,
        description: str = "",
        usage_notes: str = "",
        environment: str | None = None,
        allowed_modes: set[str] | None = None,
        allowed_token_ids: list[str] | None = None,
        state: str = "active",
    ) -> Entry:
        if not isinstance(name, str) or not name.strip():
            raise ValidationError("Entry name is required")
        spec = get_type(entry_type)
        if environment is not None and environment not in VALID_ENVIRONMENTS:
            raise ValidationError(f"Unknown environment: {environment}")
        if state not in {"active", "retired"}:
            raise ValidationError("Invalid state")
        _validate_allowed_token_ids(allowed_token_ids)
        modes = validate_modes(
            allowed_modes if allowed_modes is not None else default_modes_for_type(entry_type),
            entry_type=entry_type,
        )

        existing = self.db.query_one("SELECT id FROM entries WHERE name_ci = ?", (name_key(name),))
        if existing:
            raise DuplicateNameError("An entry with this name already exists")

        prepared: list[dict[str, Any]] = []
        seen_labels: set[str] = set()
        for raw_field in fields:
            f = dict(raw_field)
            label = f.get("label")
            if not isinstance(label, str) or not label.strip():
                raise ValidationError("Field label is required")
            if label in seen_labels:
                raise ValidationError(f"Duplicate field label: {label}")
            seen_labels.add(label)
            kind = f.get("kind")
            if kind is None:
                matched = next((s for s in spec.fields if s.label == label), None)
                kind = matched.kind if matched else None
            if kind not in VALID_FIELD_KINDS:
                raise ValidationError(f"Field {label} needs a kind of secret or plain")
            desc = f.get("description") or ""
            value = f.get("value")
            if value is None:
                value = ""
            validate_value(value)
            prepared.append({"label": label, "kind": kind, "description": desc, "value": value})

        # Validate required fields from the type.
        provided_labels = {f["label"] for f in prepared}
        for fs in spec.fields:
            if fs.required and fs.label not in provided_labels:
                raise ValidationError(f"Missing required field: {fs.label}")

        now = utcnow()
        entry_id = str(uuid.uuid4())
        alias_list: list[str] = list(aliases or [])
        try:
            with self.db.transaction() as conn:
                conn.execute(
                    "INSERT INTO entries (id, name, name_ci, aliases, type, description, "
                    "usage_notes, environment, allowed_modes, state, revision, created_at, "
                    "updated_at, allowed_token_ids) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)",
                    (
                        entry_id,
                        name,
                        name_key(name),
                        json.dumps(alias_list),
                        entry_type,
                        description,
                        usage_notes,
                        environment,
                        json.dumps({m: True for m in sorted(modes)}),
                        state,
                        now,
                        now,
                        json.dumps(allowed_token_ids) if allowed_token_ids is not None else None,
                    ),
                )
                for position, f in enumerate(prepared):
                    label = f["label"]
                    kind = f["kind"]
                    value = f["value"]
                    field_id = str(uuid.uuid4())
                    conn.execute(
                        "INSERT INTO fields (id, entry_id, label, description, kind, value, "
                        "position) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (field_id, entry_id, label, f["description"], kind, value, position),
                    )
                    if kind == "secret":
                        conn.execute(
                            "INSERT INTO field_versions (field_id, version, value, created_at) "
                            "VALUES (?, 1, ?, ?)",
                            (field_id, value, now),
                        )
        except Exception as exc:
            if _is_unique_name_violation(exc):
                raise DuplicateNameError("An entry with this name already exists") from exc
            raise
        return self.get(entry_id)

    def update(
        self,
        entry_id: str,
        *,
        expected_revision: int,
        name: str | None = None,
        aliases: list[str] | None = None,
        description: str | None = None,
        usage_notes: str | None = None,
        environment: str | None = None,
        clear_environment: bool = False,
        allowed_modes: set[str] | None = None,
        allowed_token_ids: list[str] | None = None,
        clear_allowed_token_ids: bool = False,
        fields: list[dict[str, Any]] | None = None,
        remove_fields: list[str] | None = None,
        rename_fields: dict[str, str] | None = None,
        field_order: list[str] | None = None,
    ) -> Entry:
        if clear_environment and environment is not None:
            raise ValidationError("Cannot both set and clear environment")
        if clear_allowed_token_ids and allowed_token_ids is not None:
            raise ValidationError("Cannot both set and clear allowed_token_ids")
        if environment is not None and environment not in VALID_ENVIRONMENTS:
            raise ValidationError(f"Unknown environment: {environment}")
        _validate_allowed_token_ids(allowed_token_ids)
        if field_order is not None and (
            not isinstance(field_order, list)
            or not all(isinstance(label, str) for label in field_order)
        ):
            raise ValidationError("Field order payload is invalid")
        new_fields: list[dict[str, Any]] = list(fields or [])
        removals: set[str] = set(remove_fields or [])
        seen_new_labels: set[str] = set()
        for f in new_fields:
            label = f.get("label")
            if not isinstance(label, str) or not label.strip():
                raise ValidationError("Field label is required")
            if label in seen_new_labels:
                raise ValidationError(f"Duplicate field label: {label}")
            seen_new_labels.add(label)
            if f.get("value") is not None:
                validate_value(f["value"])
            if f.get("kind") is not None and f["kind"] not in VALID_FIELD_KINDS:
                raise ValidationError("Invalid field kind")
        modes = validate_modes(allowed_modes) if allowed_modes is not None else None
        try:
            with self.db.transaction() as conn:
                row = conn.execute(
                    "SELECT * FROM entries WHERE id = ?", (entry_id,)
                ).fetchone()
                if not row:
                    raise NotFoundError("Entry not found")
                if modes is not None:
                    modes = validate_modes(modes, entry_type=row["type"])
                current_revision = int(row["revision"])
                if current_revision != expected_revision:
                    raise revision_conflict(expected_revision, current_revision)
                now = utcnow()
                new_name = name if name is not None else row["name"]
                if not new_name.strip():
                    raise ValidationError("Entry name is required")
                if name_key(new_name) != row["name_ci"]:
                    clash = conn.execute(
                        "SELECT id FROM entries WHERE name_ci = ? AND id != ?",
                        (name_key(new_name), entry_id),
                    ).fetchone()
                    if clash:
                        raise DuplicateNameError("An entry with this name already exists")
                if clear_environment:
                    new_environment: str | None = None
                elif environment is not None:
                    new_environment = environment
                else:
                    new_environment = row["environment"]

                existing_fields = {
                    r["label"]: r
                    for r in conn.execute(
                        "SELECT * FROM fields WHERE entry_id = ?", (entry_id,)
                    ).fetchall()
                }
                for label in removals:
                    if label not in existing_fields:
                        raise ValidationError(f"Unknown field to remove: {label}")
                    conn.execute(
                        "DELETE FROM fields WHERE entry_id = ? AND label = ?", (entry_id, label)
                    )
                # A renamed field keeps its id, value and older versions. In the rest of this
                # update it already has its new name.
                declared = {fs.label for fs in get_type(row["type"]).fields}
                for label, new_label in (rename_fields or {}).items():
                    if label not in existing_fields or label in declared or label in removals:
                        raise ValidationError("Only a field that you added can get a new name")
                    if not isinstance(new_label, str) or not new_label.strip():
                        raise ValidationError("Give the field a name")
                    if new_label in existing_fields or new_label in declared:
                        raise ValidationError(f"This entry already has a field named {new_label}")
                    conn.execute(
                        "UPDATE fields SET label = ? WHERE id = ?",
                        (new_label, existing_fields[label]["id"]),
                    )
                    existing_fields[new_label] = existing_fields.pop(label)
                for f in new_fields:
                    label = f["label"]
                    if label in existing_fields:
                        old = existing_fields[label]
                        kind = f.get("kind") or old["kind"]
                        if kind != old["kind"]:
                            raise ValidationError("Field kind cannot change")
                        desc = f.get("description", old["description"])
                        new_value = f.get("value")
                        if new_value is None or (
                            old["kind"] == "secret" and _is_empty_value(new_value)
                        ):
                            value = old["value"]
                        else:
                            value = validate_value(new_value)
                        conn.execute(
                            "UPDATE fields SET description = ?, value = ? WHERE id = ?",
                            (desc, value, old["id"]),
                        )
                        if old["kind"] == "secret" and value != old["value"]:
                            maxrow = conn.execute(
                                "SELECT COALESCE(MAX(version), 0) AS m FROM field_versions "
                                "WHERE field_id = ?",
                                (old["id"],),
                            ).fetchone()
                            next_version = int(maxrow["m"]) + 1
                            conn.execute(
                                "INSERT INTO field_versions (field_id, version, value, created_at) "
                                "VALUES (?, ?, ?, ?)",
                                (old["id"], next_version, value, now),
                            )
                            conn.execute(
                                "DELETE FROM field_versions WHERE field_id = ? AND version NOT IN ("
                                "SELECT version FROM field_versions WHERE field_id = ? "
                                "ORDER BY version DESC LIMIT ?)",
                                (old["id"], old["id"], MAX_VERSIONS),
                            )
                    else:
                        kind = f.get("kind")
                        if kind is None:
                            spec = get_type(row["type"])
                            matched = next((s for s in spec.fields if s.label == label), None)
                            kind = matched.kind if matched else None
                        if kind not in VALID_FIELD_KINDS:
                            raise ValidationError(f"Field {label} needs a kind of secret or plain")
                        value = f.get("value")
                        if value is None:
                            value = ""
                        validate_value(value)
                        field_id = str(uuid.uuid4())
                        posrow = conn.execute(
                            "SELECT COALESCE(MAX(position), -1) + 1 AS p FROM fields "
                            "WHERE entry_id = ?",
                            (entry_id,),
                        ).fetchone()
                        conn.execute(
                            "INSERT INTO fields (id, entry_id, label, description, kind, value, "
                            "position) "
                            "VALUES (?, ?, ?, ?, ?, ?, ?)",
                            (
                                field_id,
                                entry_id,
                                label,
                                f.get("description", ""),
                                kind,
                                value,
                                int(posrow["p"]),
                            ),
                        )
                        if kind == "secret":
                            conn.execute(
                                "INSERT INTO field_versions (field_id, version, value, created_at) "
                                "VALUES (?, 1, ?, ?)",
                                (field_id, value, now),
                            )

                # Validate resulting fields against the type's required specs.
                resulting = {
                    r["label"]: r
                    for r in conn.execute(
                        "SELECT label, value, position FROM fields WHERE entry_id = ?", (entry_id,)
                    ).fetchall()
                }
                spec = get_type(row["type"])
                for fs in spec.fields:
                    if fs.required:
                        if fs.label not in resulting:
                            raise ValidationError(f"Missing required field: {fs.label}")
                        if _is_empty_value(resulting[fs.label]["value"]):
                            raise ValidationError(f"Required field cannot be empty: {fs.label}")

                # Opt-in display order for custom fields. The list must name
                # every custom field that will exist after this update — kept
                # existing ones plus new ones — exactly once; unknown,
                # missing or duplicate labels are rejected with generic text
                # that never echoes a submitted value. Declared type fields
                # are not part of the list and never move: their positions
                # stay as they are, and custom fields follow after them.
                # Only the position column changes; field ids, kinds and
                # version history are untouched.
                if field_order is not None:
                    declared_labels = {fs.label for fs in spec.fields}
                    custom_labels = resulting.keys() - declared_labels
                    if len(field_order) != len(custom_labels) or set(field_order) != custom_labels:
                        raise ValidationError(
                            "Field order must list every custom field exactly once"
                        )
                    typed_labels = declared_labels.intersection(resulting)
                    base_position = max(
                        (resulting[label]["position"] for label in typed_labels), default=-1
                    )
                    for offset, label in enumerate(field_order):
                        conn.execute(
                            "UPDATE fields SET position = ? WHERE entry_id = ? AND label = ?",
                            (base_position + 1 + offset, entry_id, label),
                        )

                if clear_allowed_token_ids:
                    new_allowed_tokens_sql: str | None = None
                elif allowed_token_ids is not None:
                    new_allowed_tokens_sql = json.dumps(allowed_token_ids)
                else:
                    new_allowed_tokens_sql = row["allowed_token_ids"]
                cur = conn.execute(
                    """UPDATE entries SET name = ?, name_ci = ?, aliases = ?, description = ?,
                       usage_notes = ?, environment = ?, allowed_modes = ?, allowed_token_ids = ?,
                       revision = revision + 1, updated_at = ?
                       WHERE id = ? AND revision = ?""",
                    (
                        new_name,
                        name_key(new_name),
                        json.dumps(
                            list(aliases) if aliases is not None else json.loads(row["aliases"])
                        ),
                        description if description is not None else row["description"],
                        usage_notes if usage_notes is not None else row["usage_notes"],
                        new_environment,
                        json.dumps(
                            {
                                m: True
                                for m in sorted(
                                    modes
                                    if modes is not None
                                    else {
                                        k for k, v in json.loads(row["allowed_modes"]).items() if v
                                    }
                                )
                            }
                        ),
                        new_allowed_tokens_sql,
                        now,
                        entry_id,
                        expected_revision,
                    ),
                )
                if cur.rowcount != 1:
                    raise read_revision_conflict(conn, entry_id, expected_revision)
        except Exception as exc:
            if _is_unique_name_violation(exc):
                raise DuplicateNameError("An entry with this name already exists") from exc
            raise
        return self.get(entry_id)

    def retire(self, entry_id: str, *, expected_revision: int) -> Entry:
        now = utcnow()
        with self.db.transaction() as conn:
            row = conn.execute("SELECT * FROM entries WHERE id = ?", (entry_id,)).fetchone()
            if not row:
                raise NotFoundError("Entry not found")
            current_revision = int(row["revision"])
            if current_revision != expected_revision:
                raise revision_conflict(expected_revision, current_revision)
            cur = conn.execute(
                "UPDATE entries SET state = 'retired', revision = revision + 1, "
                "updated_at = ? WHERE id = ? AND revision = ?",
                (now, entry_id, expected_revision),
            )
            if cur.rowcount != 1:
                raise read_revision_conflict(conn, entry_id, expected_revision)
            # A tool that asked for this has its answer: nothing waits for the owner.
            conn.execute(
                "UPDATE retirement_requests SET status = 'approved', decided_at = ?, "
                "decided_by = 'owner', decision_note = 'Closed: the entry was retired' "
                "WHERE entry_id = ? AND status = 'pending'",
                (now, entry_id),
            )
        return self.get(entry_id)

    def reactivate(self, entry_id: str, *, expected_revision: int) -> Entry:
        with self.db.transaction() as conn:
            row = conn.execute("SELECT * FROM entries WHERE id = ?", (entry_id,)).fetchone()
            if not row:
                raise NotFoundError("Entry not found")
            current_revision = int(row["revision"])
            if current_revision != expected_revision:
                raise revision_conflict(expected_revision, current_revision)
            cur = conn.execute(
                "UPDATE entries SET state = 'active', revision = revision + 1, "
                "updated_at = ? WHERE id = ? AND revision = ?",
                (utcnow(), entry_id, expected_revision),
            )
            if cur.rowcount != 1:
                raise read_revision_conflict(conn, entry_id, expected_revision)
        return self.get(entry_id)

    def delete(self, entry_id: str, *, expected_revision: int, confirm_name: str) -> Entry:
        """Delete a retired entry for good: its fields, secret versions and links.

        Returns the entry as it was, for the activity record. Backups made before
        this call still hold it; the owner page says so.
        """
        entry = self.get(entry_id)
        with self.db.transaction() as conn:
            row = conn.execute("SELECT * FROM entries WHERE id = ?", (entry_id,)).fetchone()
            if not row:
                raise NotFoundError("Entry not found")
            current_revision = int(row["revision"])
            if current_revision != expected_revision:
                raise revision_conflict(expected_revision, current_revision)
            if row["state"] != "retired":
                raise ValidationError("Retire the entry first. Only a retired entry can be deleted")
            if not isinstance(confirm_name, str) or confirm_name.strip() != row["name"]:
                raise ValidationError("Type the exact entry name to delete it")
            # Overwrite the freed pages, so the values do not stay in the file.
            conn.execute("PRAGMA secure_delete = ON")
            conn.execute("DELETE FROM fetch_links WHERE entry_id = ?", (entry_id,))
            conn.execute("DELETE FROM mcp_deposits WHERE entry_ref = ?", (entry_id,))
            for token_row in conn.execute(
                "SELECT id, entry_limit FROM agent_tokens WHERE entry_limit IS NOT NULL"
            ).fetchall():
                limit = json.loads(token_row["entry_limit"])
                if entry_id in limit:
                    conn.execute(
                        "UPDATE agent_tokens SET entry_limit = ? WHERE id = ?",
                        (json.dumps([e for e in limit if e != entry_id]), token_row["id"]),
                    )
            # Fields, secret versions, host keys and retirement requests go with it.
            cur = conn.execute(
                "DELETE FROM entries WHERE id = ? AND revision = ? AND state = 'retired'",
                (entry_id, expected_revision),
            )
            if cur.rowcount != 1:
                raise read_revision_conflict(conn, entry_id, expected_revision)
        return entry

    def restore_version(
        self, entry_id: str, *, field_label: str, version: int, expected_revision: int
    ) -> Entry:
        with self.db.transaction() as conn:
            row = conn.execute("SELECT * FROM entries WHERE id = ?", (entry_id,)).fetchone()
            if not row:
                raise NotFoundError("Entry not found")
            current_revision = int(row["revision"])
            if current_revision != expected_revision:
                raise revision_conflict(expected_revision, current_revision)
            frow = conn.execute(
                "SELECT * FROM fields WHERE entry_id = ? AND label = ?",
                (entry_id, field_label),
            ).fetchone()
            if not frow:
                raise NotFoundError("Field not found")
            if frow["kind"] != "secret":
                raise ValidationError("Only secret fields keep versions")
            vrow = conn.execute(
                "SELECT * FROM field_versions WHERE field_id = ? AND version = ?",
                (frow["id"], version),
            ).fetchone()
            if not vrow:
                raise NotFoundError("Version not found")
            now = utcnow()
            maxrow = conn.execute(
                "SELECT COALESCE(MAX(version), 0) AS m FROM field_versions WHERE field_id = ?",
                (frow["id"],),
            ).fetchone()
            next_version = int(maxrow["m"]) + 1
            conn.execute("UPDATE fields SET value = ? WHERE id = ?", (vrow["value"], frow["id"]))
            conn.execute(
                "INSERT INTO field_versions (field_id, version, value, created_at) "
                "VALUES (?, ?, ?, ?)",
                (frow["id"], next_version, vrow["value"], now),
            )
            conn.execute(
                "DELETE FROM field_versions WHERE field_id = ? AND version NOT IN ("
                "SELECT version FROM field_versions WHERE field_id = ? "
                "ORDER BY version DESC LIMIT ?)",
                (frow["id"], frow["id"], MAX_VERSIONS),
            )
            cur = conn.execute(
                "UPDATE entries SET revision = revision + 1, updated_at = ? "
                "WHERE id = ? AND revision = ?",
                (now, entry_id, expected_revision),
            )
            if cur.rowcount != 1:
                raise read_revision_conflict(conn, entry_id, expected_revision)
        return self.get(entry_id)

    def mark_used(self, entry_id: str, *, token_id: str | None) -> None:
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE entries SET last_used_at = ?, last_used_by_token = ? WHERE id = ?",
                (utcnow(), token_id, entry_id),
            )

    def add_historical_version(
        self, entry_id: str, *, field_label: str, value: str | bytes
    ) -> bool:
        """Record an older secret value without changing the active value.

        Returns True when a new historical version was recorded.
        """
        with self.db.transaction() as conn:
            row = conn.execute("SELECT * FROM entries WHERE id = ?", (entry_id,)).fetchone()
            if not row:
                raise NotFoundError("Entry not found")
            frow = conn.execute(
                "SELECT * FROM fields WHERE entry_id = ? AND label = ?", (entry_id, field_label)
            ).fetchone()
            if not frow or frow["kind"] != "secret":
                return False
            exists = conn.execute(
                "SELECT 1 FROM field_versions WHERE field_id = ? AND value = ?",
                (frow["id"], value),
            ).fetchone()
            if exists:
                return False
            minrow = conn.execute(
                "SELECT COALESCE(MIN(version), 1) AS m FROM field_versions WHERE field_id = ?",
                (frow["id"],),
            ).fetchone()
            min_version = int(minrow["m"])
            conn.execute(
                "INSERT INTO field_versions (field_id, version, value, created_at) "
                "VALUES (?, ?, ?, ?)",
                (frow["id"], min_version - 1, value, utcnow()),
            )
            conn.execute(
                "DELETE FROM field_versions WHERE field_id = ? AND version NOT IN ("
                "SELECT version FROM field_versions WHERE field_id = ? "
                "ORDER BY version DESC LIMIT ?)",
                (frow["id"], frow["id"], MAX_VERSIONS),
            )
            return True
