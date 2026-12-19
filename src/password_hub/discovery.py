"""Non-secret discovery metadata from an entry's explicit plain fields."""

from __future__ import annotations

from typing import Any

IP_ADDRESS_FIELD = "ip_address"


def entry_ip_address(entry: Any) -> str | None:
    """Return the explicit plain ip_address field value, never a secret value."""
    for field in entry.fields:
        if field.label != IP_ADDRESS_FIELD or field.kind != "plain" or not field.has_value:
            continue
        value = field.value
        if isinstance(value, bytes):
            value = value.decode("utf-8", errors="replace")
        if isinstance(value, str):
            text = value.strip()
            if text:
                return text
    return None
