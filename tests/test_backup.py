from __future__ import annotations

import os
from pathlib import Path

import pytest

from password_hub import Vault
from password_hub.errors import BackupError, HubLockedError

PASSWORD = "backup-password"
CANARY = "SYNTH_BACKUP_CANARY_9876543210abcdef"


def _populate(v: Vault) -> tuple[str, str]:
    e = v.create_entry(
        name="BackupEntry",
        entry_type="api_key_or_token",
        fields=[
            {"label": "service", "kind": "plain", "value": "svc"},
            {"label": "base_url", "kind": "plain", "value": "https://a.test"},
            {"label": "token", "kind": "secret", "value": CANARY},
        ],
    )
    e = v.update_entry(
        e.id,
        expected_revision=e.revision,
        fields=[{"label": "token", "value": "rotated-secret"}],
    )
    _, raw_token = v.create_token("backup-token", client_name="OpenCode")
    return e.id, raw_token


def test_backup_is_encrypted_and_restores_with_password(tmp_path: Path) -> None:
    src = tmp_path / "src.db"
    v, _ = Vault.create(src, PASSWORD)
    entry_id, raw_token = _populate(v)
    data = v.create_backup()
    assert CANARY.encode() not in data
    assert b"rotated-secret" not in data
    assert raw_token.encode() not in data
    v.lock()

    target = tmp_path / "restored.db"
    Vault.restore_backup(data, target, password=PASSWORD)
    restored = Vault(target)
    restored.unlock(PASSWORD)
    entry = restored.get_entry(entry_id, reveal_secrets=True)
    token_field = next(f for f in entry.fields if f.label == "token")
    assert token_field.value == "rotated-secret"
    assert {ver.value for ver in token_field.versions} == {"rotated-secret", CANARY}
    restored_token = restored.authenticate_token(raw_token)
    assert restored_token.name == "backup-token"
    assert restored_token.client_name == "OpenCode"
    restored.lock()


def test_restore_with_recovery_key(tmp_path: Path) -> None:
    src = tmp_path / "src.db"
    v, recovery = Vault.create(src, PASSWORD)
    _populate(v)
    data = v.create_backup()
    target = tmp_path / "restored.db"
    Vault.restore_backup(data, target, recovery_key=recovery)
    restored = Vault(target)
    restored.unlock(PASSWORD)
    assert [e.name for e in restored.list_entries()] == ["BackupEntry"]
    restored.lock()


def test_wrong_key_and_corrupt_backup_leave_healthy_data_untouched(tmp_path: Path) -> None:
    src = tmp_path / "src.db"
    v, recovery = Vault.create(src, PASSWORD)
    entry_id, _ = _populate(v)
    data = v.create_backup()
    v.lock()

    # Healthy existing target
    target = tmp_path / "healthy.db"
    hv, _ = Vault.create(target, "healthy-pw")
    hv.create_entry(name="HealthyOnly", entry_type="other", fields=[])
    hv.lock()
    snap = target.read_bytes()

    with pytest.raises(BackupError) as exc:
        Vault.restore_backup(data, target, password="wrong-password")
    assert exc.value.code == "BACKUP_WRONG_KEY"
    assert target.read_bytes() == snap

    # Corrupt payload
    corrupted = data.replace(b'"payload": "', b'"payload": "AAAA')
    with pytest.raises(BackupError):
        Vault.restore_backup(corrupted, target, password=PASSWORD)
    assert target.read_bytes() == snap
    assert Vault(target).locked
    check = Vault(target)
    check.unlock("healthy-pw")
    assert [e.name for e in check.list_entries()] == ["HealthyOnly"]
    check.lock()
    snap = target.read_bytes()

    # Non-backup garbage
    with pytest.raises(BackupError):
        Vault.restore_backup(b"not a backup", target, password=PASSWORD)
    assert target.read_bytes() == snap

    # Missing key
    with pytest.raises(BackupError):
        Vault.restore_backup(data, target)
    # Wrong recovery key
    with pytest.raises(BackupError):
        Vault.restore_backup(data, target, recovery_key="AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH")


def test_interrupted_restore_leaves_target_untouched(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    src = tmp_path / "src.db"
    v, _ = Vault.create(src, PASSWORD)
    _populate(v)
    data = v.create_backup()
    v.lock()

    target = tmp_path / "healthy.db"
    hv, _ = Vault.create(target, "healthy-pw")
    hv.create_entry(name="KeepMe", entry_type="other", fields=[])
    hv.lock()
    snap = target.read_bytes()
    kr_snap = Path(str(target) + ".keyring.json").read_bytes()

    import password_hub.backup as backup_mod

    real_replace = os.replace

    def fail_on_db(src_path: str, dst_path: str) -> None:
        if str(dst_path) == str(target):
            raise OSError("simulated interruption")
        real_replace(src_path, dst_path)

    monkeypatch.setattr(os, "replace", fail_on_db)
    with pytest.raises(BackupError) as interrupted:
        backup_mod.restore_backup(data, target, password=PASSWORD)
    assert target.read_bytes() == snap
    assert Path(str(target) + ".keyring.json").read_bytes() == kr_snap
    # The persistent write failure also prevents rollback. Keep recovery material
    # until writes work again; a fresh locked vault must then finish recovery.
    assert interrupted.value.details["rollback_complete"] is False
    assert Path(str(target) + ".restore.json").exists()
    monkeypatch.setattr(os, "replace", real_replace)
    assert Vault(target).locked
    assert target.read_bytes() == snap
    assert Path(str(target) + ".keyring.json").read_bytes() == kr_snap
    leftovers = [p for p in tmp_path.iterdir() if p.name.startswith(".restore-")]
    assert leftovers == []


def test_backup_requires_unlocked_vault(vault_path: Path) -> None:
    v, _ = Vault.create(vault_path, PASSWORD)
    v.lock()
    with pytest.raises(HubLockedError):
        v.create_backup()
