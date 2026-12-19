"""Discovery metadata tests: explicit plain ip_address field."""

from __future__ import annotations

from pathlib import Path

from password_hub.discovery import entry_ip_address
from password_hub.mcp_server import _entry_detail_payload, _entry_search_payload
from password_hub.vault import Vault

PASSWORD = "correct horse battery staple"


def test_ip_address_is_explicit_field_and_returned_by_mcp(tmp_path: Path) -> None:
    vault, _ = Vault.create(tmp_path / "vault.db", PASSWORD)
    try:
        # RFC 5737 documentation addresses only; no real LAN values.
        entry = vault.create_entry(
            name="Device — Example host",
            entry_type="other",
            description="Description IP 203.0.113.22 must not be guessed",
            fields=[
                {"label": "ip_address", "kind": "plain", "value": "203.0.113.183"},
                {"label": "host", "kind": "plain", "value": "203.0.113.16"},
                {"label": "token", "kind": "secret", "value": "203.0.113.250"},
            ],
        )
        assert entry_ip_address(entry) == "203.0.113.183"
        search_payload = _entry_search_payload(entry)
        detail_payload = _entry_detail_payload(entry)
        assert search_payload["ip_address"] == "203.0.113.183"
        assert detail_payload["ip_address"] == "203.0.113.183"
        assert "203.0.113.250" not in str(search_payload)
        assert "203.0.113.250" not in str(detail_payload)
        # No explicit ip_address field means no guessed IP is surfaced.
        no_ip = vault.create_entry(
            name="Device — No explicit IP",
            entry_type="other",
            description="Only in description 203.0.113.22",
            fields=[{"label": "host", "kind": "plain", "value": "203.0.113.16"}],
        )
        assert entry_ip_address(no_ip) is None
        assert _entry_detail_payload(no_ip)["ip_address"] is None
    finally:
        vault.lock()
