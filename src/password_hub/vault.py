"""Vault facade: lifecycle (lock/unlock/recovery), entries, search, tokens, import, backup."""

from __future__ import annotations

import contextlib
from pathlib import Path
from typing import Any

from . import crypto
from .activity import ActivityLog
from .backup import create_backup as _create_backup
from .backup import recover_interrupted_restore
from .backup import restore_backup as _restore_backup
from .db import Database
from .entries import EntryStore
from .errors import AuthError, HubLockedError, NotFoundError, ValidationError
from .importer import apply_import, preview, scan_directory, scan_paths
from .keyring import Keyring, read_key_file, write_key_file
from .models import ActivityEvent, AgentToken, Entry, ImportProposal, ImportResult
from .search import SearchIndex
from .tokens import TokenStore, insecure_mcp_enabled


class Vault:
    def __init__(self, db_path: Path | str):
        self.db_path = Path(db_path)
        recover_interrupted_restore(self.db_path)
        self._deposit_limiter: Any = None
        self._db: Database | None = None
        self._db_key: bytes | None = None
        self._keyring: Keyring | None = None
        self.locked = True
        self.session_epoch = 0
        self.entries = EntryStoreProxy(self)
        self.tokens = TokenStoreProxy(self)
        self.activity = ActivityProxy(self)
        self.search = SearchProxy(self)

    @property
    def maintenance(self) -> Any:
        from .maintenance import MaintenanceService

        return MaintenanceService(self, limiter=self._deposit_limiter)

    # ---- lifecycle -------------------------------------------------------
    @classmethod
    def create(cls, db_path: Path | str, password: str) -> tuple[Vault, str]:
        if not password:
            raise ValidationError("Password must not be empty")
        recover_interrupted_restore(db_path)
        if Path(db_path).exists():
            raise ValidationError("A database already exists at this path")
        db_key = crypto.random_db_key()
        recovery_key = crypto.generate_recovery_key()
        keyring = Keyring.create(db_path, db_key, password, recovery_key)
        vault = cls(db_path)
        vault._keyring = keyring
        vault._db_key = db_key
        vault._db = Database(vault.db_path, db_key)
        vault.locked = False
        vault.session_epoch = 1
        vault._get_activity().record("unlock", "ok", source_address="setup")
        return vault, recovery_key

    def _require_unlocked(self) -> Database:
        if self.locked or self._db is None or self._db_key is None:
            raise HubLockedError()
        return self._db

    def _get_keyring(self) -> Keyring:
        self._require_unlocked()
        assert self._keyring is not None
        return self._keyring

    def _get_entries(self) -> EntryStore:
        return EntryStore(self._require_unlocked())

    def _get_tokens(self) -> TokenStore:
        return TokenStore(self._require_unlocked())

    def _get_activity(self) -> ActivityLog:
        return ActivityLog(self._require_unlocked())

    def unlock(self, password: str) -> None:
        if not self.locked:
            return
        recover_interrupted_restore(self.db_path)
        if not self.db_path.exists():
            raise AuthError("Vault does not exist")
        keyring = Keyring.load(self.db_path)
        db_key = keyring.unwrap_password(password)
        db = Database(self.db_path, db_key)
        self._keyring = keyring
        self._db_key = db_key
        self._db = db
        self.locked = False
        self.session_epoch += 1
        ActivityLog(db).record("unlock", "ok", source_address="password")

    def unlock_with_key_file(self, key_file: Path | str) -> None:
        if not self.locked:
            return
        recover_interrupted_restore(self.db_path)
        if not self.db_path.exists():
            raise AuthError("Vault does not exist")
        keyring = Keyring.load(self.db_path)
        db_key = read_key_file(key_file)
        try:
            db = Database(self.db_path, db_key)
        except Exception as exc:
            raise AuthError("Key file does not unlock this vault") from exc
        # Verify the key actually decrypts the encrypted database contents.
        try:
            db.query_one("SELECT count(*) AS c FROM entries")
        except Exception as exc:
            db.close()
            raise AuthError("Key file does not unlock this vault") from exc
        self._keyring = keyring
        self._db_key = db_key
        self._db = db
        self.locked = False
        self.session_epoch += 1
        ActivityLog(db).record("unlock", "ok", source_address="key-file")

    def lock(self) -> None:
        if self._db is not None:
            self._db.close()
        self._db = None
        self._db_key = None
        self._keyring = None
        self.locked = True
        self.session_epoch += 1

    def export_key_file(self, path: Path | str) -> Path:
        """Opt-in unattended unlock key file, written with mode 0600."""
        self._require_unlocked()
        assert self._db_key is not None
        return write_key_file(path, self._db_key)

    def change_password(self, old_password: str, new_password: str) -> None:
        keyring = self._get_keyring()
        assert self._db_key is not None
        if not new_password:
            raise ValidationError("New password must not be empty")
        # Verify old password against the envelope before changing.
        try:
            unwrapped = keyring.unwrap_password(old_password)
        except AuthError:
            raise
        if unwrapped != self._db_key:
            raise AuthError("Incorrect password")
        keyring.rewrap_password(self._db_key, new_password)
        self._get_activity().record("unlock", "password_changed")

    def recover(self, recovery_key: str, new_password: str) -> str:
        """Recover with the recovery key: new password, new recovery key, new session epoch.

        Both key envelopes are written in a single atomic keyring save. A vault that
        was unlocked stays unlocked with the recovered key; a locked vault stays
        locked (the caller must unlock with the new password). Recovery is still
        recorded in the activity log in both cases.
        """
        if not new_password:
            raise ValidationError("New password must not be empty")
        if not self.db_path.exists():
            raise AuthError("Vault does not exist")
        keyring = Keyring.load(self.db_path)
        db_key = keyring.unwrap_recovery(recovery_key)
        new_recovery_key = crypto.generate_recovery_key()
        keyring.rewrap_both(db_key, new_password, new_recovery_key)
        self.session_epoch += 1
        if self._db is not None and not self.locked:
            # End all sessions: reopen the active connection with the new keyring.
            self._db.close()
            self._db = Database(self.db_path, db_key)
            self._keyring = keyring
            self._db_key = db_key
            ActivityLog(self._db).record(
                "recovery", "ok", source_address=f"epoch:{self.session_epoch}"
            )
        else:
            # Locked vault: record the event without granting a session.
            temp_db = Database(self.db_path, db_key)
            try:
                ActivityLog(temp_db).record(
                    "recovery", "ok", source_address=f"epoch:{self.session_epoch}"
                )
            finally:
                temp_db.close()
            self.locked = True
            self._db = None
            self._db_key = None
            self._keyring = None
        return new_recovery_key

    def set_key_file_enabled(self, enabled: bool, path: Path | str | None = None) -> Path | None:
        """Opt-in key-file unlock setting persisted in meta; key file written if path given."""
        db = self._require_unlocked()
        if enabled:
            if path is None:
                raise ValidationError("A key-file path is required when enabling key-file unlock")
            target = self.export_key_file(path)
            with db.transaction() as conn:
                conn.execute(
                    "INSERT INTO meta (key, value) VALUES ('key_file_enabled', '1') "
                    "ON CONFLICT(key) DO UPDATE SET value = '1'"
                )
                conn.execute(
                    "INSERT INTO meta (key, value) VALUES ('key_file_path', ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (str(target),),
                )
            return target
        with db.transaction() as conn:
            row = conn.execute(
                "SELECT value FROM meta WHERE key = 'key_file_path'"
            ).fetchone()
            stored_path = Path(row["value"]) if row and row["value"] else None
            conn.execute("DELETE FROM meta WHERE key IN ('key_file_enabled', 'key_file_path')")
        if stored_path is not None:
            with contextlib.suppress(FileNotFoundError):
                stored_path.unlink()
        return None

    # ---- entry operations ------------------------------------------------
    def create_entry(self, **kwargs: Any) -> Entry:
        entry = self._get_entries().create(**kwargs)
        self._get_activity().record("entry_created", "ok", entry_id=entry.id, entry_name=entry.name)
        return entry

    def update_entry(self, entry_id: str, **kwargs: Any) -> Entry:
        entry = self._get_entries().update(entry_id, **kwargs)
        self._get_activity().record("entry_updated", "ok", entry_id=entry.id, entry_name=entry.name)
        return entry

    def get_entry(self, entry_id: str, *, reveal_secrets: bool = False) -> Entry:
        self._require_unlocked()
        return self._get_entries().get(entry_id, reveal_secrets=reveal_secrets)

    def get_entry_by_name(self, name: str, *, reveal_secrets: bool = False) -> Entry:
        self._require_unlocked()
        return self._get_entries().get_by_name(name, reveal_secrets=reveal_secrets)

    def list_entries(self, *, include_retired: bool = False) -> list[Entry]:
        self._require_unlocked()
        return self._get_entries().list_entries(include_retired=include_retired)

    def retire_entry(self, entry_id: str, *, expected_revision: int) -> Entry:
        entry = self._get_entries().retire(entry_id, expected_revision=expected_revision)
        self._get_activity().record("entry_retired", "ok", entry_id=entry.id, entry_name=entry.name)
        return entry

    def reactivate_entry(self, entry_id: str, *, expected_revision: int) -> Entry:
        entry = self._get_entries().reactivate(entry_id, expected_revision=expected_revision)
        self._get_activity().record(
            "entry_updated", "ok", entry_id=entry.id, entry_name=entry.name
        )
        return entry

    def restore_version(
        self, entry_id: str, *, field_label: str, version: int, expected_revision: int
    ) -> Entry:
        entry = self._get_entries().restore_version(
            entry_id, field_label=field_label, version=version, expected_revision=expected_revision
        )
        self._get_activity().record(
            "version_restored",
            "ok",
            entry_id=entry.id,
            entry_name=entry.name,
            field=field_label,
        )
        return entry

    def search_entries(self, query: str, *, limit: int = 50) -> list[Entry]:
        db = self._require_unlocked()
        return SearchIndex(db).search(query, limit=limit)

    # ---- agent-facing (token-scoped) operations -------------------------
    def _authenticate_agent(self, raw_token: str | None) -> AgentToken:
        if insecure_mcp_enabled() and not raw_token:
            self._require_unlocked()
            return self._get_tokens().ensure_anonymous()
        return self._get_tokens().authenticate(raw_token or "")

    def authenticate_token(self, raw_token: str) -> AgentToken:
        return self._authenticate_agent(raw_token)

    def create_token(
        self,
        name: str,
        *,
        entry_scope: str | None = None,
        entry_limit: list[str] | None = None,
        grants: list[str] | None = None,
        client_name: str | None = None,
    ) -> tuple[AgentToken, str]:
        token, raw = self._get_tokens().create(
            name, entry_scope=entry_scope, entry_limit=entry_limit, grants=grants,
            client_name=client_name,
        )
        self._get_activity().record(
            "token_created",
            "ok",
            token_id=token.id,
            token_name=token.name,
        )
        for scope, enabled in sorted(token.grants.items()):
            if enabled:
                self._get_activity().record(
                    "grant_updated",
                    "ok",
                    token_id=token.id,
                    token_name=token.name,
                    field=scope,
                )
        return token, raw

    def get_token(self, token_id: str) -> AgentToken:
        self._require_unlocked()
        return self._get_tokens().get(token_id)

    def set_token_grants(
        self, token_id: str, grants: dict[str, bool], *, granted_by: str = "owner"
    ) -> AgentToken:
        from .grants import GrantService

        updated_grants = GrantService(self._require_unlocked()).set_grants(
            token_id, grants, granted_by=granted_by
        )
        token_name = self._get_tokens().get(token_id).name
        for scope, enabled in sorted(updated_grants.items()):
            if scope in grants:
                self._get_activity().record(
                    "grant_updated",
                    "ok" if enabled else "revoked",
                    token_id=token_id,
                    token_name=token_name,
                    field=scope,
                )
        return self.get_token(token_id)

    def list_tokens(self) -> list[AgentToken]:
        self._require_unlocked()
        return self._get_tokens().list()

    def revoke_token(self, token_id: str) -> AgentToken:
        token = self._get_tokens().revoke(token_id)
        self._get_activity().record("token_revoked", "ok", token_id=token.id, token_name=token.name)
        return token

    def record_token_use(self, token_id: str, *, entry_id: str | None = None) -> None:
        self._get_tokens().record_use(token_id, entry_id=entry_id)

    def _check_token_entry(self, token: AgentToken, entry: Entry, action: str) -> None:
        if not self._get_tokens().can_access_entry(token, entry):
            self._get_activity().record(
                action,
                "denied",
                token_id=token.id,
                token_name=token.name,
                entry_id=entry.id,
                entry_name=entry.name,
            )
            raise NotFoundError("Entry not found")

    def agent_search(
        self, raw_token: str, query: str, *, source_address: str | None = None
    ) -> list[Entry]:
        db = self._require_unlocked()
        token = self._authenticate_agent(raw_token)
        hits = SearchIndex(db).search(query)
        tokens = self._get_tokens()
        # Metadata only; filter by token entry limits and never include secret values.
        visible: list[Entry] = []
        for entry in hits:
            if not tokens.can_access_entry(token, entry):
                continue
            visible.append(entry)
        self._get_activity().record(
            "search",
            "ok",
            token_id=token.id,
            token_name=token.name,
            source_address=source_address,
        )
        tokens.record_use(token.id)
        return visible

    def agent_get_entry(
        self, raw_token: str, entry_ref: str, *, source_address: str | None = None
    ) -> Entry:
        self._require_unlocked()
        token = self._authenticate_agent(raw_token)
        store = self._get_entries()
        try:
            entry = store.get(entry_ref, reveal_secrets=False)
        except NotFoundError:
            entry = store.get_by_name(entry_ref, reveal_secrets=False)
        if entry.state != "active":
            raise NotFoundError("Entry not found")
        self._check_token_entry(token, entry, "get")
        self._get_activity().record(
            "get",
            "ok",
            token_id=token.id,
            token_name=token.name,
            entry_id=entry.id,
            entry_name=entry.name,
            source_address=source_address,
        )
        self._get_tokens().record_use(token.id, entry_id=entry.id)
        store.mark_used(entry.id, token_id=token.id)
        return entry

    def verify_token(self, raw_token: str) -> AgentToken:
        return self._authenticate_agent(raw_token)

    # ---- import ----------------------------------------------------------
    def import_scan_directory(self, directory: Path | str) -> list[ImportProposal]:
        self._require_unlocked()
        return scan_directory(Path(directory))

    def import_scan_files(self, files: list[Path | str]) -> list[ImportProposal]:
        self._require_unlocked()
        return scan_paths([Path(f) for f in files])

    def import_preview(self, proposals: list[ImportProposal]) -> list[dict[str, Any]]:
        self._require_unlocked()
        return preview(proposals)

    def import_apply(
        self, proposals: list[ImportProposal], *, confirm: bool = False
    ) -> ImportResult:
        self._require_unlocked()
        result = apply_import(self._get_entries(), proposals, confirm=confirm)
        if confirm:
            self._get_activity().record(
                "import",
                "ok",
                entry_name=",".join(result.created + result.updated)[:200] or None,
            )
        return result

    # ---- backup ----------------------------------------------------------
    def create_backup(self) -> bytes:
        db = self._require_unlocked()
        assert self._db_key is not None
        keyring = self._get_keyring()
        data = _create_backup(db, self._db_key, keyring)
        self._get_activity().record("backup", "ok")
        return data

    @staticmethod
    def restore_backup(
        data: bytes,
        target_db_path: Path | str,
        *,
        password: str | None = None,
        recovery_key: str | None = None,
    ) -> Path:
        return _restore_backup(data, target_db_path, password=password, recovery_key=recovery_key)

    # ---- activity --------------------------------------------------------
    def list_activity(self, *, limit: int = 200) -> list[ActivityEvent]:
        self._require_unlocked()
        return self._get_activity().list(limit=limit)


# Thin proxies so the vault keeps one object but exposes familiar stores.
class EntryStoreProxy:
    def __init__(self, vault: Vault):
        self._vault = vault

    def _store(self) -> EntryStore:
        return self._vault._get_entries()

    def get(self, entry_id: str, *, reveal_secrets: bool = False) -> Entry:
        self._vault._require_unlocked()
        return self._store().get(entry_id, reveal_secrets=reveal_secrets)

    def get_by_name(self, name: str, *, reveal_secrets: bool = False) -> Entry:
        self._vault._require_unlocked()
        return self._store().get_by_name(name, reveal_secrets=reveal_secrets)

    def list(self, *, include_retired: bool = False) -> list[Entry]:
        self._vault._require_unlocked()
        return self._store().list_entries(include_retired=include_retired)

    def restore_version(
        self, entry_id: str, *, field_label: str, version: int, expected_revision: int
    ) -> Entry:
        return self._vault.restore_version(
            entry_id, field_label=field_label, version=version, expected_revision=expected_revision
        )


class TokenStoreProxy:
    def __init__(self, vault: Vault):
        self._vault = vault

    def authenticate(self, raw_token: str) -> AgentToken:
        return self._vault.authenticate_token(raw_token)


class ActivityProxy:
    def __init__(self, vault: Vault):
        self._vault = vault

    def list(self, *, limit: int = 200) -> list[ActivityEvent]:
        return self._vault.list_activity(limit=limit)


class SearchProxy:
    def __init__(self, vault: Vault):
        self._vault = vault

    def search(self, query: str, *, limit: int = 50) -> list[Entry]:
        return self._vault.search_entries(query, limit=limit)
