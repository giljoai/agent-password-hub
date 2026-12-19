from __future__ import annotations

import pytest

from password_hub import Entry, Vault
from password_hub.errors import ConflictError, DuplicateNameError, NotFoundError, ValidationError


def _ssh(v: Vault, name: str = "Prod SSH") -> Entry:
    return v.create_entry(
        name=name,
        entry_type="ssh_access",
        fields=[
            {"label": "host", "kind": "plain", "value": "prod.example.test"},
            {"label": "username", "kind": "plain", "value": "deploy"},
            {"label": "private_key", "kind": "secret", "value": "KEY\n"},
        ],
    )


def test_create_and_secret_hiding(vault: Vault) -> None:
    e = _ssh(vault)
    assert e.type == "ssh_access"
    assert e.allowed_modes == {"hub"}
    assert e.revision == 1
    assert e.last_used_at is None
    assert any(f.label == "private_key" for f in e.fields)
    # default get hides secret values
    got = vault.get_entry(e.id)
    secret_field = next(f for f in got.fields if f.kind == "secret")
    assert secret_field.value is None
    assert secret_field.versions == []
    revealed = vault.get_entry(e.id, reveal_secrets=True)
    assert next(f for f in revealed.fields if f.label == "private_key").value == "KEY\n"
    meta = revealed.plain_metadata()
    fields_meta = meta["fields"]
    assert isinstance(fields_meta, list)
    assert fields_meta[0]["kind"] == "plain"


def test_duplicate_names_case_insensitive(vault: Vault) -> None:
    _ssh(vault, "EXAMPLE_API")
    with pytest.raises(DuplicateNameError):
        _ssh(vault, "example_api")
    with pytest.raises(DuplicateNameError):
        vault.create_entry(
            name="Example_Api",
            entry_type="other",
            fields=[],
        )


def test_validation_errors(vault: Vault) -> None:
    with pytest.raises(ValidationError):
        vault.create_entry(name="  ", entry_type="other", fields=[])
    with pytest.raises(ValidationError):
        vault.create_entry(name="x", entry_type="api_key_or_token", fields=[])
    with pytest.raises(ValidationError):
        vault.create_entry(name="y", entry_type="other", fields=[], environment="mars")
    with pytest.raises(ValidationError):
        vault.create_entry(name="z", entry_type="other", fields=[], allowed_modes=set())
    with pytest.raises(ValidationError):
        vault.create_entry(
            name="w", entry_type="other", fields=[], allowed_modes={"owner_only", "hub"}
        )
    with pytest.raises(ValidationError):
        vault.create_entry(
            name="big",
            entry_type="other",
            fields=[{"label": "n", "kind": "secret", "value": "x" * (1024 * 1024 + 1)}],
        )
    with pytest.raises(ValidationError):
        vault.create_entry(
            name="kindless",
            entry_type="other",
            fields=[{"label": "n", "value": "x"}],
        )


def test_byte_exact_value_and_1mb_boundary(vault: Vault) -> None:
    value = "  line1\nline2\t \n"
    e = vault.create_entry(
        name="Exact",
        entry_type="other",
        fields=[{"label": "blob", "kind": "secret", "value": value}],
    )
    assert vault.get_entry(e.id, reveal_secrets=True).fields[0].value == value
    big = "a" * (1024 * 1024)
    e2 = vault.create_entry(
        name="Big",
        entry_type="other",
        fields=[{"label": "blob", "kind": "secret", "value": big}],
    )
    assert vault.get_entry(e2.id, reveal_secrets=True).fields[0].value == big


def test_update_revision_conflict_and_blank_secret_unchanged(vault: Vault) -> None:
    e = vault.create_entry(
        name="Entry",
        entry_type="api_key_or_token",
        fields=[
            {"label": "service", "kind": "plain", "value": "svc"},
            {"label": "base_url", "kind": "plain", "value": "https://a.test"},
            {"label": "token", "kind": "secret", "value": "secret1"},
        ],
        aliases=["alias1"],
    )
    updated = vault.update_entry(
        e.id,
        expected_revision=1,
        description="desc",
        aliases=["alias2"],
        environment="production",
        fields=[
            {"label": "token", "value": ""},  # blank secret -> unchanged
            {"label": "service", "value": "svc2"},
        ],
    )
    assert updated.revision == 2
    assert updated.description == "desc"
    assert updated.aliases == ["alias2"]
    assert updated.environment == "production"
    assert updated.allowed_modes == {"hub", "fetch"}
    rev = vault.get_entry(e.id, reveal_secrets=True)
    assert next(f for f in rev.fields if f.label == "token").value == "secret1"
    assert next(f for f in rev.fields if f.label == "service").value == "svc2"

    with pytest.raises(ConflictError):
        vault.update_entry(e.id, expected_revision=1, description="stale")

    with pytest.raises(DuplicateNameError):
        e2 = vault.create_entry(name="Other", entry_type="other", fields=[])
        vault.update_entry(e2.id, expected_revision=1, name="entry")
    with pytest.raises(ValidationError):
        vault.update_entry(
            e.id, expected_revision=2, fields=[{"label": "token", "kind": "plain", "value": "x"}]
        )
    with pytest.raises(ValidationError):
        vault.update_entry(e.id, expected_revision=2, remove_fields=["missing"])


def test_versions_trim_to_last_10_and_restore(vault: Vault) -> None:
    e = vault.create_entry(
        name="Rotating",
        entry_type="other",
        fields=[{"label": "secret", "kind": "secret", "value": "v1"}],
    )
    revision = e.revision
    for i in range(2, 14):
        e = vault.update_entry(
            e.id,
            expected_revision=revision,
            fields=[{"label": "secret", "value": f"v{i}"}],
        )
        revision = e.revision
    revealed = vault.get_entry(e.id, reveal_secrets=True)
    secret = next(f for f in revealed.fields if f.label == "secret")
    assert secret.value == "v13"
    assert len(secret.versions) == 10
    assert [v.version for v in secret.versions] == [13, 12, 11, 10, 9, 8, 7, 6, 5, 4]
    assert "v2" not in [v.value for v in secret.versions]

    # restore older version 5 -> creates new current version 14
    restored = vault.restore_version(
        e.id, field_label="secret", version=5, expected_revision=revision
    )
    assert restored.revision == revision + 1
    # restore_version returns a redacted entry; reveal explicitly to verify history.
    assert next(f for f in restored.fields if f.label == "secret").value is None
    restored_revealed = vault.get_entry(e.id, reveal_secrets=True)
    secret2 = next(f for f in restored_revealed.fields if f.label == "secret")
    assert secret2.value == "v5"
    assert secret2.versions[0].version == 14
    assert len(secret2.versions) == 10

    with pytest.raises(ConflictError):
        vault.restore_version(e.id, field_label="secret", version=5, expected_revision=revision)
    with pytest.raises(NotFoundError):
        vault.restore_version(
            restored.id, field_label="nope", version=1, expected_revision=restored.revision
        )
    with pytest.raises(NotFoundError):
        vault.restore_version(
            restored.id, field_label="secret", version=999, expected_revision=restored.revision
        )


def test_restore_plain_field_rejected(vault: Vault) -> None:
    e = vault.create_entry(
        name="PlainEntry",
        entry_type="other",
        fields=[{"label": "p", "kind": "plain", "value": "x"}],
    )
    with pytest.raises(ValidationError):
        vault.restore_version(e.id, field_label="p", version=1, expected_revision=1)


def test_retire_and_list(vault: Vault) -> None:
    e = _ssh(vault, "Retire Me")
    retired = vault.retire_entry(e.id, expected_revision=1)
    assert retired.state == "retired"
    assert retired.revision == 2
    assert [x.name for x in vault.list_entries()] == []
    assert [x.name for x in vault.list_entries(include_retired=True)] == ["Retire Me"]
    with pytest.raises(ConflictError):
        vault.retire_entry(e.id, expected_revision=1)
    with pytest.raises(NotFoundError):
        vault.retire_entry("missing", expected_revision=1)


def test_update_adds_and_removes_fields(vault: Vault) -> None:
    e = vault.create_entry(
        name="Custom",
        entry_type="other",
        fields=[{"label": "a", "kind": "plain", "value": "1"}],
    )
    e2 = vault.update_entry(
        e.id,
        expected_revision=1,
        fields=[
            {"label": "b", "kind": "secret", "value": "s"},
            {"label": "a", "description": "desc"},
        ],
        remove_fields=[],
    )
    labels = {f.label: f for f in e2.fields}
    assert labels["a"].value == "1"
    assert labels["a"].description == "desc"
    assert labels["b"].value is None
    e3 = vault.update_entry(e2.id, expected_revision=2, remove_fields=["a"])
    assert [f.label for f in e3.fields] == ["b"]
