from __future__ import annotations

from pathlib import Path

import pytest

from password_hub import Vault
from password_hub.errors import ValidationError

CANARY = "SYNTH_CANARY_NEVER_LEAK_5f4e3d2c1b0a"


def test_canary_never_leaks_anywhere(vault_path: Path, tmp_path: Path) -> None:
    v, recovery = Vault.create(vault_path, "canary-password")
    entry = v.create_entry(
        name="Canary Entry",
        entry_type="api_key_or_token",
        fields=[
            {"label": "service", "kind": "plain", "value": "canary svc"},
            {"label": "base_url", "kind": "plain", "value": "https://canary.test"},
            {"label": "token", "kind": "secret", "value": CANARY, "description": "canary token"},
        ],
        aliases=["canary alias"],
        description="canary entry",
        usage_notes="canary usage",
    )
    _, raw_token = v.create_token("canary-token", entry_scope="all_active")

    # metadata and search surfaces
    meta = str(entry.plain_metadata())
    assert CANARY not in meta
    hits = v.search_entries("canary")
    assert CANARY not in str([h.plain_metadata() for h in hits])
    agent_hits = v.agent_search(raw_token, "canary", source_address="127.0.0.1")
    assert CANARY not in str([h.plain_metadata() for h in agent_hits])
    agent_entry = v.agent_get_entry(raw_token, entry.id, source_address="127.0.0.1")
    assert CANARY not in str(agent_entry.plain_metadata())

    # errors
    with pytest.raises(ValidationError) as exc:
        v.create_entry(
            name="TooBig",
            entry_type="other",
            fields=[{"label": "s", "kind": "secret", "value": CANARY + "x" * (1024 * 1024)}],
        )
    assert CANARY not in str(exc.value) and CANARY not in str(exc.value.to_dict())

    # activity log
    events = str([ev.__dict__ for ev in v.list_activity()])
    assert CANARY not in events

    # preview
    folder = tmp_path / "import"
    folder.mkdir()
    (folder / "c.env").write_text(f"TOKEN={CANARY}\n")
    proposals = v.import_scan_directory(folder)
    pv = str(v.import_preview(proposals))
    assert CANARY not in pv
    assert CANARY[:2] in pv and CANARY[-2:] in pv

    # backup file
    backup = v.create_backup()
    assert CANARY.encode() not in backup

    # raw database file is encrypted
    v.lock()
    assert CANARY.encode() not in vault_path.read_bytes()
    assert CANARY.encode() not in Path(str(vault_path) + ".keyring.json").read_bytes()

    # recovery key is never logged
    vault_text = vault_path.read_bytes()
    assert recovery.encode() not in vault_text
