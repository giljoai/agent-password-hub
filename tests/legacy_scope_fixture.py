"""Reusable legacy token-scope fixture (synthetic data only).

Builds a real encrypted SQLCipher vault at the legacy token-scope baseline
schema (``schema_version`` 5: migrations 001 through 005) and fills it with
the legacy rows that the explicit token-scope work must keep interpreting
without any rewrite:

* ``agent_tokens.entry_limit``: SQL NULL (legacy all-active), ``[]`` (none),
  a selected list, and a revoked token that still owns an active grant.
* ``entries.allowed_token_ids``: SQL NULL (all), ``[]`` (none), a selected
  list, a revoked-only list, matching and mismatching pairs, an
  ``owner_only``-mode entry, an owner-only-type entry and a retired entry.
* ``token_grants``: independent active and revoked rows per token/scope.

Invocation / restore inputs
-----------------------------------------
``FIXTURE_INVOCATION`` below names the builder, the pytest fixture name and
the exact synthetic restore inputs:

* builder: ``build_legacy_scope_vault(db_path)`` (importable as
  ``tests.legacy_scope_fixture`` from the repository root or as
  ``legacy_scope_fixture`` with ``tests/`` on ``sys.path``).
* pytest fixture: ``legacy_scope_vault`` in ``tests/test_access_scope_upgrade.py``.
* restore inputs: :data:`PASSWORD`, :data:`RECOVERY_KEY`, the on-disk pair
  ``vault.db`` + ``vault.db.keyring.json``, and the fixed synthetic token /
  entry ids and raw bearer strings returned in :class:`LegacyScopeFixture`.
  No vault binary or raw credential is tracked in the repository; every
  build is fresh from the baseline SQL schema and synthetic constants here.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from password_hub import crypto
from password_hub.db import MIGRATIONS_DIR, _split_sql, connect_encrypted
from password_hub.grants import SCOPES
from password_hub.keyring import Keyring, keyring_path

PASSWORD = "correct horse battery staple"
RECOVERY_KEY = "SYNT-HETI-CKEY-AAAA-BBBB-CCCC-DDDD-EEEE"
CANARY = "SYNTH_LEGACY_CANARY_VALUE_9f8e7d6c"
LEGACY_SCHEMA_VERSION = 5
CREATED_AT = "2026-01-01T00:00:00+00:00"
REVOKED_AT = "2026-02-01T00:00:00+00:00"

FIXTURE_INVOCATION: dict[str, Any] = {
    "builder": "legacy_scope_fixture.build_legacy_scope_vault(db_path)",
    "module": "tests/legacy_scope_fixture.py",
    "pytest_fixture": "legacy_scope_vault (tests/test_access_scope_upgrade.py)",
    "restore_inputs": {
        "password": PASSWORD,
        "recovery_key": RECOVERY_KEY,
        "schema_version": LEGACY_SCHEMA_VERSION,
        "db_files": ["vault.db", "vault.db.keyring.json"],
    },
}

TOKEN_IDS: dict[str, str] = {
    "all": "11111111-1111-4111-8111-111111111111",
    "none": "22222222-2222-4222-8222-222222222222",
    "selected": "33333333-3333-4333-8333-333333333333",
    "revoked": "44444444-4444-4444-8444-444444444444",
    "outside": "55555555-5555-4555-8555-555555555555",
}

ENTRY_IDS: dict[str, str] = {
    "open": "a1111111-1111-4111-8111-111111111111",
    "none": "a2222222-2222-4222-8222-222222222222",
    "sel_match": "a3333333-3333-4333-8333-333333333333",
    "sel_mismatch": "a4444444-4444-4444-8444-444444444444",
    "scoped_only": "a5555555-5555-4555-8555-555555555555",
    "outside_match": "a6666666-6666-4666-8666-666666666666",
    "owner_mode": "a7777777-7777-4777-8777-777777777777",
    "owner_type": "a8888888-8888-4888-8888-888888888888",
    "retired": "a9999999-9999-4999-8999-999999999999",
    "revoked_only": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
}

RAW_TOKENS: dict[str, str] = {
    key: f"synth-legacy-token-{key}-not-a-real-credential"
    for key in TOKEN_IDS
}

# token key -> (entry_limit as stored: None=SQL NULL, [] or list, revoked_at)
TOKEN_ROWS: dict[str, tuple[list[str] | None, str | None]] = {
    "all": (None, None),
    "none": ([], None),
    "selected": (
        [
            ENTRY_IDS["open"],
            ENTRY_IDS["sel_match"],
            ENTRY_IDS["scoped_only"],
            ENTRY_IDS["owner_mode"],
            ENTRY_IDS["owner_type"],
            ENTRY_IDS["retired"],
        ],
        None,
    ),
    "revoked": ([ENTRY_IDS["open"], ENTRY_IDS["sel_match"]], REVOKED_AT),
    "outside": ([ENTRY_IDS["outside_match"], ENTRY_IDS["sel_mismatch"]], None),
}

# token key -> {scope: revoked_at or None} for stored token_grants rows.
GRANT_ROWS: dict[str, dict[str, str | None]] = {
    "all": {"create_entry": None, "update_entry_metadata": REVOKED_AT},
    "none": {"rotate_secret": None},
    "selected": {
        "update_entry_metadata": None,
        "request_retirement": None,
        "rotate_secret": REVOKED_AT,
    },
    "revoked": {"create_entry": None, "rotate_secret": None},
    "outside": {
        "update_entry_metadata": None,
        "rotate_secret": None,
        "request_retirement": None,
    },
}

# entry key -> (name, entry_type, allowed_modes, state, allowed_token_ids stored)
ENTRY_ROWS: dict[str, tuple[str, str, set[str], str, list[str] | None]] = {
    "open": ("Legacy Open", "api_key_or_token", {"hub", "fetch"}, "active", None),
    "none": ("Legacy None", "api_key_or_token", {"hub", "fetch"}, "active", []),
    "sel_match": (
        "Legacy Selected Match",
        "api_key_or_token",
        {"hub", "fetch"},
        "active",
        [TOKEN_IDS["all"], TOKEN_IDS["selected"], TOKEN_IDS["revoked"]],
    ),
    "sel_mismatch": (
        "Legacy Selected Mismatch",
        "api_key_or_token",
        {"hub"},
        "active",
        [TOKEN_IDS["none"]],
    ),
    "scoped_only": ("Legacy Scoped Only", "api_key_or_token", {"fetch"}, "active", None),
    "outside_match": (
        "Legacy Outside Match",
        "api_key_or_token",
        {"hub"},
        "active",
        [TOKEN_IDS["outside"]],
    ),
    "owner_mode": ("Legacy Owner Mode", "api_key_or_token", {"owner_only"}, "active", None),
    "owner_type": (
        "Legacy Website Login",
        "website_login",
        {"owner_only"},
        "active",
        None,
    ),
    "retired": ("Legacy Retired", "api_key_or_token", {"hub", "fetch"}, "retired", None),
    "revoked_only": (
        "Legacy Revoked Only",
        "api_key_or_token",
        {"hub", "fetch"},
        "active",
        [TOKEN_IDS["revoked"]],
    ),
}

EXPECTED_SCOPES: dict[str, str] = {
    "all": "all_active",
    "none": "selected_only",
    "selected": "selected_only",
    "revoked": "selected_only",
    "outside": "selected_only",
}

EXPECTED_LIMITS: dict[str, list[str] | None] = {
    key: (None if limit is None else list(limit))
    for key, (limit, _revoked_at) in TOKEN_ROWS.items()
}

EXPECTED_GRANTS: dict[str, dict[str, bool]] = {
    token_key: {
        scope: (GRANT_ROWS[token_key].get(scope, "missing") is None)
        for scope in SCOPES
    }
    for token_key in TOKEN_IDS
}

OWNER_ONLY_TYPES = frozenset({"website_login", "recovery_codes", "secure_note"})


def _is_owner_only(entry_key: str) -> bool:
    _name, entry_type, modes, _state, _allowed = ENTRY_ROWS[entry_key]
    return entry_type in OWNER_ONLY_TYPES or "owner_only" in modes


def expected_reciprocal(token_key: str, entry_key: str) -> bool:
    """Legacy stored-logic access decision for one token/entry pair."""
    limit, revoked_at = TOKEN_ROWS[token_key]
    entry_id = ENTRY_IDS[entry_key]
    if revoked_at is not None:
        return False
    if limit is not None and entry_id not in limit:
        return False
    _name, _entry_type, _modes, _state, allowed = ENTRY_ROWS[entry_key]
    token_id = TOKEN_IDS[token_key]
    return allowed is None or token_id in allowed


def expected_discover(token_key: str, entry_key: str) -> bool:
    _name, _entry_type, _modes, state, _allowed = ENTRY_ROWS[entry_key]
    return (state == "active" and expected_reciprocal(token_key, entry_key)
            and not _is_owner_only(entry_key))


def expected_hub(token_key: str, entry_key: str) -> bool:
    return (
        expected_discover(token_key, entry_key)
        and "hub" in ENTRY_ROWS[entry_key][2]
        and not _is_owner_only(entry_key)
    )


def expected_fetch(token_key: str, entry_key: str) -> bool:
    return (
        expected_discover(token_key, entry_key)
        and "fetch" in ENTRY_ROWS[entry_key][2]
        and not _is_owner_only(entry_key)
    )


def expected_applicable(token_key: str, entry_key: str, scope: str) -> bool:
    if scope == "create_entry":
        return False
    token_live = TOKEN_ROWS[token_key][1] is None
    _name, _entry_type, _modes, state, _allowed = ENTRY_ROWS[entry_key]
    return (
        EXPECTED_GRANTS[token_key][scope]
        and token_live
        and state == "active"
        and expected_reciprocal(token_key, entry_key)
        and not _is_owner_only(entry_key)
    )


@dataclass(frozen=True)
class LegacyScopeFixture:
    db_path: Path
    password: str
    recovery_key: str
    db_key: bytes
    raw_tokens: dict[str, str]
    token_ids: dict[str, str]
    entry_ids: dict[str, str]
    expected_scopes: dict[str, str]
    expected_limits: dict[str, list[str] | None]
    expected_grants: dict[str, dict[str, bool]]

    @property
    def keyring_path(self) -> Path:
        return keyring_path(self.db_path)


def _baseline_schema_statements() -> list[str]:
    statements: list[str] = []
    for version in range(1, LEGACY_SCHEMA_VERSION + 1):
        matches = sorted(MIGRATIONS_DIR.glob(f"{version:03d}_*.sql"))
        if not matches:
            raise AssertionError(f"baseline migration {version} is missing")
        for statement in _split_sql(matches[0].read_text(encoding="utf-8")):
            statements.append(statement)
    return statements


def _entry_fields(entry_key: str) -> list[tuple[str, str, str]]:
    if ENTRY_ROWS[entry_key][1] == "website_login":
        return [
            ("url", "plain", "https://site.example.test"),
            ("username", "plain", "owner"),
            ("password", "secret", CANARY),
        ]
    return [
        ("service", "plain", "Legacy synthetic"),
        ("base_url", "plain", "https://api.example.test"),
        ("token", "secret", CANARY),
    ]


def build_legacy_scope_vault(
    db_path: Path | str,
    *,
    password: str = PASSWORD,
    recovery_key: str = RECOVERY_KEY,
) -> LegacyScopeFixture:
    """Create a fresh legacy-schema SQLCipher vault and synthetic rows."""
    path = Path(db_path)
    if path.exists():
        raise FileExistsError(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    db_key = crypto.random_db_key()
    Keyring.create(path, db_key, password, recovery_key)
    conn = connect_encrypted(path, db_key)
    try:
        for statement in _baseline_schema_statements():
            conn.execute(statement)
        for version in range(1, LEGACY_SCHEMA_VERSION + 1):
            conn.execute(
                "INSERT INTO schema_version (version, applied_at) VALUES (?, ?)",
                (version, CREATED_AT),
            )
        conn.execute(
            "INSERT INTO settings (id, server_instructions, link_lifetime_seconds, "
            "address_binding_enabled, limits, updated_at) VALUES (1, ?, 60, 1, ?, ?)",
            ("Legacy fixture settings", json.dumps({}), CREATED_AT),
        )
        for token_key, token_id in TOKEN_IDS.items():
            limit, revoked_at = TOKEN_ROWS[token_key]
            conn.execute(
                "INSERT INTO agent_tokens (id, name, token_hash, entry_limit, created_at, "
                "revoked_at) VALUES (?, ?, ?, ?, ?, ?)",
                (
                    token_id,
                    f"legacy-{token_key}",
                    crypto.hash_token(RAW_TOKENS[token_key]),
                    json.dumps(limit) if limit is not None else None,
                    CREATED_AT,
                    revoked_at,
                ),
            )
        for token_key, rows in GRANT_ROWS.items():
            for scope, revoked_at in rows.items():
                conn.execute(
                    "INSERT INTO token_grants (token_id, scope, granted_at, granted_by, "
                    "revoked_at) VALUES (?, ?, ?, 'owner', ?)",
                    (TOKEN_IDS[token_key], scope, CREATED_AT, revoked_at),
                )
        for entry_key, entry_id in ENTRY_IDS.items():
            name, entry_type, modes, state, allowed = ENTRY_ROWS[entry_key]
            conn.execute(
                "INSERT INTO entries (id, name, name_ci, aliases, type, description, "
                "usage_notes, environment, allowed_modes, state, revision, created_at, "
                "updated_at, allowed_token_ids) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)",
                (
                    entry_id,
                    name,
                    name.casefold(),
                    json.dumps([]),
                    entry_type,
                    f"Synthetic legacy entry {entry_key}",
                    f"Legacy usage notes for {entry_key}",
                    "test",
                    json.dumps({mode: True for mode in sorted(modes)}),
                    state,
                    CREATED_AT,
                    CREATED_AT,
                    json.dumps(allowed) if allowed is not None else None,
                ),
            )
            for position, (label, kind, value) in enumerate(_entry_fields(entry_key)):
                field_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"legacy-fixture:{entry_id}:{label}"))
                conn.execute(
                    "INSERT INTO fields (id, entry_id, label, description, kind, value, "
                    "position) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (
                        field_id,
                        entry_id,
                        label,
                        f"Legacy field {label}",
                        kind,
                        value,
                        position,
                    ),
                )
                if kind == "secret":
                    conn.execute(
                        "INSERT INTO field_versions (field_id, version, value, created_at) "
                        "VALUES (?, 1, ?, ?)",
                        (field_id, value, CREATED_AT),
                    )
        conn.commit()
    finally:
        conn.close()
    return LegacyScopeFixture(
        db_path=path,
        password=password,
        recovery_key=recovery_key,
        db_key=db_key,
        raw_tokens=dict(RAW_TOKENS),
        token_ids=dict(TOKEN_IDS),
        entry_ids=dict(ENTRY_IDS),
        expected_scopes=dict(EXPECTED_SCOPES),
        expected_limits={
            key: (list(limit) if limit is not None else None)
            for key, limit in EXPECTED_LIMITS.items()
        },
        expected_grants={k: dict(v) for k, v in EXPECTED_GRANTS.items()},
    )


def snapshot_scope_and_grant_rows(db_path: Path | str, db_key: bytes) -> dict[str, Any]:
    """Return raw stored scope/grant columns for byte-level before/after checks."""
    conn = connect_encrypted(Path(db_path), db_key)
    try:
        tokens = [
            dict(row)
            for row in conn.execute(
                "SELECT id, name, token_hash, entry_limit, created_at, revoked_at "
                "FROM agent_tokens ORDER BY id"
            ).fetchall()
        ]
        entries = [
            dict(row)
            for row in conn.execute(
                "SELECT id, name, type, allowed_modes, state, revision, allowed_token_ids "
                "FROM entries ORDER BY id"
            ).fetchall()
        ]
        grants = [
            dict(row)
            for row in conn.execute(
                "SELECT token_id, scope, granted_at, granted_by, revoked_at "
                "FROM token_grants ORDER BY token_id, scope"
            ).fetchall()
        ]
        schema_version = conn.execute(
            "SELECT COALESCE(MAX(version), 0) AS v FROM schema_version"
        ).fetchone()["v"]
    finally:
        conn.close()
    return {
        "schema_version": int(schema_version),
        "agent_tokens": tokens,
        "entries": entries,
        "token_grants": grants,
    }
