from __future__ import annotations

import hashlib
import os
import shutil
from pathlib import Path

import pytest

from password_hub import Vault
from password_hub.errors import AuthError, BackupError, RecoveryError

SYNTH_CANARY = "SYNTH_VERIFY_CANARY_0123456789abcdefABCDEF"


def _hashes(root: Path) -> dict[str, str]:
    return {
        str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def test_multiline_nul_and_utf8_boundary_round_trip(tmp_path: Path) -> None:
    v, _ = Vault.create(tmp_path / "v.db", "pw")
    values = [
        "",
        "single-line",
        "line1\nline2\n",
        "trailing spaces   \n\t\r\n",
        "nul\x00byte",
        "é" * 1000,
        "x" * (1024 * 1024),
    ]
    for index, value in enumerate(values):
        e = v.create_entry(
            name=f"Exact{index}",
            entry_type="other",
            fields=[{"label": "blob", "kind": "secret", "value": value}],
        )
        assert v.get_entry(e.id, reveal_secrets=True).fields[0].value == value
    v.lock()


def test_recovery_on_clean_host_copy_rotates_keys_and_epoch(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    v, old_recovery = Vault.create(source / "vault.db", "old-pw")
    e = v.create_entry(
        name="Keep",
        entry_type="other",
        fields=[{"label": "s", "kind": "secret", "value": SYNTH_CANARY}],
    )
    v.lock()

    clean = tmp_path / "clean"
    clean.mkdir()
    for p in source.iterdir():
        if p.is_file():
            shutil.copy2(p, clean / p.name)

    recovered = Vault(clean / "vault.db")
    before = recovered.session_epoch
    new_recovery = recovered.recover(old_recovery, "new-pw")
    assert new_recovery != old_recovery
    assert recovered.session_epoch != before
    with pytest.raises(RecoveryError):
        recovered.recover(old_recovery, "another")
    recovered.unlock("new-pw")
    assert recovered.get_entry(e.id, reveal_secrets=True).fields[0].value == SYNTH_CANARY
    recovered.lock()

    # Source host data is unchanged and still unlocks with the original password.
    still = Vault(source / "vault.db")
    still.unlock("old-pw")
    assert still.get_entry(e.id, reveal_secrets=True).fields[0].value == SYNTH_CANARY
    still.lock()


def test_key_file_rejects_any_group_or_other_permission(tmp_path: Path) -> None:
    v, _ = Vault.create(tmp_path / "v.db", "pw")
    key_path = v.export_key_file(tmp_path / "db.key")
    v.lock()
    for mode in (0o640, 0o604, 0o660):
        key_path.chmod(mode)
        fresh = Vault(tmp_path / "v.db")
        with pytest.raises(AuthError) as exc:
            fresh.unlock_with_key_file(key_path)
        assert exc.value.code == "INSECURE_KEY_FILE"
    key_path.chmod(0o600)
    fresh = Vault(tmp_path / "v.db")
    fresh.unlock_with_key_file(key_path)
    assert not fresh.locked
    fresh.lock()


def test_at_rest_vault_directory_contains_no_synthetic_secret(tmp_path: Path) -> None:
    v, recovery = Vault.create(tmp_path / "vault.db", "pw")
    v.create_entry(
        name="Canary",
        entry_type="other",
        fields=[{"label": "secret", "kind": "secret", "value": SYNTH_CANARY}],
    )
    backup = v.create_backup()
    v.lock()
    files = [p for p in tmp_path.rglob("*") if p.is_file()]
    assert files
    for path in files:
        raw = path.read_bytes()
        assert SYNTH_CANARY.encode() not in raw, path.name
        assert recovery.encode() not in raw, path.name
    assert SYNTH_CANARY.encode() not in backup


def test_imported_env_plain_fields_stay_plain(tmp_path: Path) -> None:
    v, _ = Vault.create(tmp_path / "v.db", "pw")
    folder = tmp_path / "import"
    folder.mkdir()
    (folder / "sample.env").write_text(
        "# Demo API credentials\nBASE_URL=https://api.example.test\n# Synthetic token\n"
        "TOKEN=SYNTH_VERIFY_TOKEN_123456\n",
        encoding="utf-8",
    )
    proposals = v.import_scan_directory(folder)
    assert len(proposals) == 1
    v.import_apply(proposals, confirm=True)
    entry = v.list_entries()[0]
    assert entry.type == "api_key_or_token"
    by_label = {f.label: f for f in entry.fields}
    # Type spec: service and base_url are plain, token is secret.
    assert by_label["service"].kind == "plain"
    assert by_label["base_url"].kind == "plain"
    assert by_label["token"].kind == "secret"
    assert by_label["BASE_URL"].kind == "plain"
    assert by_label["TOKEN"].kind == "secret"


def test_interrupted_restore_after_db_swap_leaves_target_untouched(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    src = tmp_path / "src.db"
    v, _ = Vault.create(src, "backup-pw")
    v.create_entry(name="FromBackup", entry_type="other", fields=[])
    data = v.create_backup()
    v.lock()

    target = tmp_path / "healthy.db"
    hv, _ = Vault.create(target, "healthy-pw")
    hv.create_entry(name="KeepMe", entry_type="other", fields=[])
    hv.lock()
    db_snap = target.read_bytes()
    kr_snap = Path(str(target) + ".keyring.json").read_bytes()

    real_replace = os.replace

    def fail_on_keyring(src_path: str, dst_path: str) -> None:
        if str(dst_path).endswith(".keyring.json"):
            raise OSError("simulated interruption between database and keyring swap")
        real_replace(src_path, dst_path)

    monkeypatch.setattr(os, "replace", fail_on_keyring)
    with pytest.raises(BackupError):
        Vault.restore_backup(data, target, password="backup-pw")
    monkeypatch.setattr(os, "replace", real_replace)

    assert target.read_bytes() == db_snap
    assert Path(str(target) + ".keyring.json").read_bytes() == kr_snap
    check = Vault(target)
    check.unlock("healthy-pw")
    assert [e.name for e in check.list_entries()] == ["KeepMe"]
    check.lock()
