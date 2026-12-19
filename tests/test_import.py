from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from password_hub import Vault
from password_hub.errors import ValidationError
from password_hub.importer import preview, redact_value

FIXTURE = Path(__file__).parent / "fixtures" / "import_sample"


def _hashes(root: Path) -> dict[str, str]:
    return {
        str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def test_scan_directory_parses_types_and_hints(vault: Vault) -> None:
    proposals = vault.import_scan_directory(FIXTURE)
    by_source = {p.source_file: p for p in proposals}
    assert set(by_source) == {
        "sample.env",
        "ssh_prod.key",
        "ssh_prod.pub",
        "credentials.json",
        "recovery_codes.txt",
        "notes.txt",
        "sample.env.bak",
        "old.env",
    }
    env = by_source["sample.env"]
    assert env.entry_type == "api_key_or_token"
    api_key_value = env.fields["API_KEY"]
    assert isinstance(api_key_value, str)
    assert api_key_value.startswith("SYNTH_CANARY_API_KEY")
    assert env.metadata["desc:API_KEY"] == "Synthetic canary token for import tests"
    assert "Demo API credentials" in env.description
    assert env.metadata["kind:API_KEY"] == "secret"
    assert env.metadata["kind:BASE_URL"] == "plain"

    key = by_source["ssh_prod.key"]
    assert key.entry_type == "ssh_access"
    assert "BEGIN OPENSSH PRIVATE KEY" in key.fields["private_key"]
    assert key.fields["port"] == "22"

    pub = by_source["ssh_prod.pub"]
    assert pub.entry_type == "ssh_access"
    assert "ssh-ed25519" in pub.fields["public_key"]

    js = by_source["credentials.json"]
    assert js.entry_type == "file_credential"
    assert "client_secret" in js.fields["file"]

    rec = by_source["recovery_codes.txt"]
    assert rec.entry_type == "recovery_codes"
    assert "AAAA-BBBB-CCCC" in rec.fields["codes"]

    notes = by_source["notes.txt"]
    assert notes.entry_type == "secure_note"

    bak = by_source["sample.env.bak"]
    assert bak.older_version_of == "sample.env"
    assert bak.retired is True
    assert bak.name == "sample.env"

    retired = by_source["old.env"]
    assert retired.retired is True
    assert retired.older_version_of is None


def test_redacted_preview_and_no_writes_without_confirm(vault: Vault) -> None:
    proposals = vault.import_scan_directory(FIXTURE)
    pv = vault.import_preview(proposals)
    env_pv = next(p for p in pv if p["source_file"] == "sample.env")
    fields = env_pv["fields"]
    assert fields["API_KEY"]["redacted"].startswith("SY")
    assert fields["API_KEY"]["redacted"].endswith("ef (len 37)")
    assert fields["API_KEY"]["length"] == 37
    assert "SYNTH_CANARY_API_KEY_1234567890abcdef" not in str(pv)
    assert "SYNTH_CANARY_OLD_API_KEY_000000000" not in str(pv)
    assert "SYNTH_CANARY_RETIRED_VALUE_x" not in str(pv)
    assert "SYNTH_CANARY_JSON_SECRET_abcdef123456" not in str(pv)

    with pytest.raises(ValidationError) as exc:
        vault.import_apply(proposals)
    assert exc.value.code == "CONFIRM_REQUIRED"
    assert vault.list_entries(include_retired=True) == []


def test_redact_short_values() -> None:
    assert redact_value("abc") == "*** (len 3)"
    assert redact_value("abcd") == "**** (len 4)"
    assert redact_value("abcde") == "ab…de (len 5)"


def test_confirm_apply_creates_and_leaves_sources_untouched(vault: Vault) -> None:
    before = _hashes(FIXTURE)
    proposals = vault.import_scan_directory(FIXTURE)
    result = vault.import_apply(proposals, confirm=True)
    after = _hashes(FIXTURE)
    assert before == after

    names = {e.name for e in vault.list_entries(include_retired=True)}
    assert result.created
    assert result.skipped or result.updated or result.retired
    # fresh import with no base entry: .bak becomes retired, _retired becomes retired
    retired_names = {
        e.name for e in vault.list_entries(include_retired=True) if e.state == "retired"
    }
    assert "old.env" in retired_names
    # .bak material attaches to the matching entry and never creates a new active entry
    active_names = {e.name for e in vault.list_entries()}
    assert "sample.env" in active_names
    assert sum(1 for e in vault.list_entries(include_retired=True) if e.name == "sample.env") == 1
    assert "ssh_prod.key" in names
    assert "notes.txt" in names

    # second apply skips duplicates
    result2 = vault.import_apply(proposals, confirm=True)
    assert result2.created == []
    assert result2.skipped


def test_bak_adds_older_version_never_new_active(tmp_path: Path) -> None:
    v, _ = Vault.create(tmp_path / "v.db", "pw")
    folder = tmp_path / "folder"
    folder.mkdir()
    (folder / "service.env").write_text("# current\nTOKEN=current-value-123\n")
    (folder / "service.env.bak").write_text("# old\nTOKEN=older-value-456\n")
    proposals = v.import_scan_directory(folder)
    assert len(proposals) == 2
    result = v.import_apply(proposals, confirm=True)
    assert "service.env" in result.created
    active = [e for e in v.list_entries() if e.name == "service.env"]
    assert len(active) == 1
    revealed = v.get_entry(active[0].id, reveal_secrets=True)
    token = next(f for f in revealed.fields if f.label == "TOKEN")
    assert token.value == "current-value-123"
    values = [ver.value for ver in token.versions]
    assert "older-value-456" in values
    # still active value unchanged by .bak
    assert values[0] == "current-value-123"


def test_scan_files_and_invalid_env_lines(tmp_path: Path) -> None:
    v, _ = Vault.create(tmp_path / "v.db", "pw")
    f = tmp_path / "x.env"
    f.write_text('export GOOD_ONE=value1\nnot a line\n# comment\nQUOTED="hello world"\n')
    proposals = v.import_scan_files([f])
    assert len(proposals) == 1
    assert proposals[0].fields["GOOD_ONE"] == "value1"
    assert proposals[0].fields["QUOTED"] == "hello world"
    assert preview(proposals)[0]["fields"]["QUOTED"]["length"] == 11


def test_skip_binary_and_unknown_extensions(tmp_path: Path) -> None:
    v, _ = Vault.create(tmp_path / "v.db", "pw")
    binfile = tmp_path / "blob.bin"
    binfile.write_bytes(b"\xff\xfe\x00binary")
    proposals = v.import_scan_files([binfile])
    assert proposals == []
