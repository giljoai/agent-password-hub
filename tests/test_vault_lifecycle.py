from __future__ import annotations

import stat
from pathlib import Path

import pytest

from password_hub import Vault
from password_hub.errors import AuthError, HubLockedError, RecoveryError, ValidationError


def test_create_default_locked_and_hub_locked_error(vault_path: Path) -> None:
    v, recovery = Vault.create(vault_path, "pw")
    assert not v.locked
    assert len(recovery.split("-")) == 8
    v.lock()
    assert v.locked
    with pytest.raises(HubLockedError) as exc:
        v.search_entries("anything")
    assert exc.value.code == "HUB_LOCKED"
    with pytest.raises(HubLockedError):
        v.list_entries()
    with pytest.raises(HubLockedError):
        v.create_entry(name="x", entry_type="other", fields=[])


def test_unlock_password_lifecycle(vault_path: Path) -> None:
    v, _ = Vault.create(vault_path, "pw")
    v.create_entry(
        name="One", entry_type="other", fields=[{"label": "n", "kind": "secret", "value": "v"}]
    )
    v.lock()

    fresh = Vault(vault_path)
    assert fresh.locked
    with pytest.raises(AuthError):
        fresh.unlock("wrong")
    fresh.unlock("pw")
    assert not fresh.locked
    assert [e.name for e in fresh.list_entries()] == ["One"]
    fresh.lock()
    assert fresh.locked


def test_unlock_wrong_key_file_and_permissions(vault_path: Path, tmp_path: Path) -> None:
    v, _ = Vault.create(vault_path, "pw")
    v.lock()
    fresh = Vault(vault_path)
    bad = tmp_path / "bad.key"
    bad.write_text("0" * 64)
    bad.chmod(0o600)
    with pytest.raises(AuthError):
        fresh.unlock_with_key_file(bad)

    reopened, _ = Vault(vault_path), None
    reopened.unlock("pw")
    key_path = tmp_path / "db.key"
    reopened.export_key_file(key_path)
    reopened.lock()
    with pytest.raises(AuthError) as off:
        Vault(vault_path).unlock_with_key_file(key_path)
    assert off.value.code == "KEY_FILE_OFF"
    reopened.unlock("pw")
    reopened.set_key_file_enabled(True, key_path)
    assert stat.S_IMODE(key_path.stat().st_mode) == 0o600
    reopened.lock()

    by_file = Vault(vault_path)
    by_file.unlock_with_key_file(key_path)
    assert not by_file.locked
    by_file.lock()

    key_path.chmod(0o644)
    insecure = Vault(vault_path)
    with pytest.raises(AuthError) as exc:
        insecure.unlock_with_key_file(key_path)
    assert exc.value.code == "INSECURE_KEY_FILE"


def test_set_key_file_enabled_meta(vault: Vault, tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        vault.set_key_file_enabled(True)
    p = vault.set_key_file_enabled(True, tmp_path / "auto.key")
    assert p is not None and p.exists()
    vault.lock()
    v2 = Vault(vault.db_path)
    v2.unlock_with_key_file(tmp_path / "auto.key")
    v2.set_key_file_enabled(False)
    assert v2.set_key_file_enabled(False) is None


def test_change_password(vault_path: Path) -> None:
    v, _ = Vault.create(vault_path, "old")
    with pytest.raises(ValidationError):
        v.change_password("old", "")
    with pytest.raises(AuthError):
        v.change_password("wrong", "new")
    v.change_password("old", "new")
    v.lock()
    fresh = Vault(vault_path)
    with pytest.raises(AuthError):
        fresh.unlock("old")
    fresh.unlock("new")


def test_recovery_rotates_recovery_and_bumps_epoch(vault_path: Path) -> None:
    v, recovery = Vault.create(vault_path, "old")
    entry = v.create_entry(
        name="Keep", entry_type="other", fields=[{"label": "n", "kind": "secret", "value": "x"}]
    )
    assert entry.name == "Keep"
    epoch_before = v.session_epoch
    with pytest.raises(ValidationError):
        v.recover(recovery, "")
    with pytest.raises(RecoveryError):
        v.recover("AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH", "new")

    new_recovery = v.recover(recovery, "newpw")
    assert new_recovery != recovery
    assert v.session_epoch > epoch_before
    assert v.locked, "a recovery always leaves the vault locked"
    v.unlock("newpw")
    assert [e.name for e in v.list_entries()] == ["Keep"]
    v.lock()

    # Old recovery key no longer works; new one does; new password works.
    v2 = Vault(vault_path)
    with pytest.raises(RecoveryError):
        v2.recover(recovery, "x")
    v2.unlock("newpw")
    assert [e.name for e in v2.list_entries()] == ["Keep"]
    v2.lock()

    v3 = Vault(vault_path)
    v3.recover(new_recovery, "third")
    v3.lock()
    v4 = Vault(vault_path)
    v4.unlock("third")
    assert len(v4.list_entries()) == 1


def test_hub_locked_after_restart_path(vault_path: Path) -> None:
    v, _ = Vault.create(vault_path, "pw")
    v.lock()
    v2 = Vault(vault_path)
    assert v2.locked
    with pytest.raises(HubLockedError):
        v2.list_tokens()
