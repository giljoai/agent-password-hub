from __future__ import annotations

from password_hub import Vault

CANARY = "SYNTH_SEARCH_CANARY_abcdef0123456789"


def test_forgiving_search_and_retired_excluded(vault: Vault) -> None:
    e = vault.create_entry(
        name="Example_API",
        entry_type="api_key_or_token",
        fields=[
            {"label": "service", "kind": "plain", "value": "Example API"},
            {"label": "base_url", "kind": "plain", "value": "https://api.example.test"},
            {
                "label": "token",
                "kind": "secret",
                "value": CANARY,
                "description": "token that says web login",
            },
        ],
        aliases=["primary cloud"],
        description="Example API credentials",
        usage_notes="Use for DNS changes on example.test only",
    )
    # loose spacing/underscores/hyphens
    assert [x.id for x in vault.search_entries("example api")] == [e.id]
    assert [x.id for x in vault.search_entries("EXAMPLE-API")] == [e.id]
    assert [x.id for x in vault.search_entries("exampleapi")] == [e.id]
    # aliases, descriptions, usage notes, field labels/descriptions, plain values
    assert [x.id for x in vault.search_entries("primary cloud")] == [e.id]
    assert [x.id for x in vault.search_entries("API credentials")] == [e.id]
    assert [x.id for x in vault.search_entries("DNS changes")] == [e.id]
    assert [x.id for x in vault.search_entries("web login")] == [e.id]
    assert [x.id for x in vault.search_entries("example api")] == [e.id]
    # secret values are not indexed
    assert vault.search_entries(CANARY) == []
    assert vault.search_entries("SYNTH_SEARCH") == []

    # no secret in result metadata
    for hit in vault.search_entries("example api"):
        assert CANARY not in str(hit.plain_metadata())
        token = next(f for f in hit.fields if f.label == "token")
        assert token.value is None

    # retired hidden
    vault.retire_entry(e.id, expected_revision=e.revision)
    assert vault.search_entries("example api") == []


def test_empty_query_lists_active_ranked_by_name(vault: Vault) -> None:
    vault.create_entry(name="zeta", entry_type="other", fields=[])
    vault.create_entry(name="Alpha", entry_type="other", fields=[])
    vault.create_entry(name="Retired", entry_type="other", fields=[], state="retired")
    assert [e.name for e in vault.search_entries("")] == ["Alpha", "zeta"]


def test_search_ranking_and_open_entry(vault: Vault) -> None:
    vault.create_entry(
        name="alpha other", entry_type="other", fields=[], description="mentions beta"
    )
    vault.create_entry(name="beta", entry_type="other", fields=[])
    hits = vault.search_entries("beta")
    assert hits[0].name == "beta"
    # Search can open entries with no secret values exposed.
    assert all(all(f.value is None or f.kind == "plain" for f in h.fields) for h in hits)


def test_search_cli_vault_proxy(vault: Vault) -> None:
    vault.create_entry(name="ProxyTarget", entry_type="other", fields=[])
    assert [e.name for e in vault.search.search("proxy target")] == ["ProxyTarget"]
    assert [e.name for e in vault.search_entries("proxytarget")] == ["ProxyTarget"]
