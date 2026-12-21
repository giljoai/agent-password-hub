"""Domain models returned by the core library."""

from __future__ import annotations

from dataclasses import dataclass, field

# Canonical agent-token entry scope values. Storage stays the existing
# entry_limit column: SQL NULL is all_active, any JSON list (including []) is
# selected_only. Legacy rows keep their stored value; nothing is migrated.
ENTRY_SCOPE_SELECTED_ONLY = "selected_only"
ENTRY_SCOPE_ALL_ACTIVE = "all_active"
ENTRY_SCOPES: tuple[str, ...] = (ENTRY_SCOPE_SELECTED_ONLY, ENTRY_SCOPE_ALL_ACTIVE)


@dataclass
class FieldVersion:
    version: int
    value: str | bytes
    created_at: str


@dataclass
class Field:
    id: str
    label: str
    description: str
    kind: str  # "secret" | "plain"
    value: str | bytes | None  # None when secret not revealed or owner-only
    has_value: bool = True
    versions: list[FieldVersion] = field(default_factory=list)


@dataclass
class Entry:
    id: str
    name: str
    aliases: list[str]
    type: str
    description: str
    usage_notes: str
    environment: str | None
    allowed_modes: set[str]
    state: str  # "active" | "retired"
    revision: int
    created_at: str
    updated_at: str
    last_used_at: str | None = None
    last_used_by_token: str | None = None
    fields: list[Field] = field(default_factory=list)
    allowed_token_ids: list[str] | None = None

    def plain_metadata(self) -> dict[str, object]:
        """Metadata-only view safe for agents (no secret values)."""
        return {
            "id": self.id,
            "name": self.name,
            "aliases": list(self.aliases),
            "type": self.type,
            "description": self.description,
            "usage_notes": self.usage_notes,
            "environment": self.environment,
            "allowed_modes": sorted(self.allowed_modes),
            "state": self.state,
            "revision": self.revision,
            "fields": [
                {
                    "label": f.label,
                    "description": f.description,
                    "kind": f.kind,
                    "has_value": f.has_value,
                    "value": f.value if f.kind == "plain" else None,
                }
                for f in self.fields
            ],
        }


@dataclass
class AgentToken:
    id: str
    name: str
    token_hash: str
    entry_limit: list[str] | None
    created_at: str
    revoked_at: str | None = None
    last_used_at: str | None = None
    last_used_entry: str | None = None
    # Independent, default-off maintenance scopes granted by the owner.
    # Keys are scope names from ``password_hub.grants.SCOPES``; absent means off.
    grants: dict[str, bool] = field(default_factory=dict)
    client_name: str | None = None
    # Empty means never. Ask ``tokens.token_state`` if the token still works.
    expires_at: str | None = None

    @property
    def entry_scope(self) -> str:
        """Canonical scope derived from the persisted ``entry_limit`` value."""
        return ENTRY_SCOPE_ALL_ACTIVE if self.entry_limit is None else ENTRY_SCOPE_SELECTED_ONLY


@dataclass
class ActivityEvent:
    id: int
    occurred_at: str
    token_id: str | None
    token_name: str | None
    entry_id: str | None
    entry_name: str | None
    field: str | None
    action: str
    outcome: str
    source_address: str | None


@dataclass
class RetirementRequest:
    id: str
    entry_id: str
    entry_name: str
    entry_revision: int
    token_id: str
    token_name: str | None
    source_ip: str | None
    reason: str
    status: str  # "pending" | "approved" | "rejected"
    created_at: str
    decided_at: str | None = None
    decided_by: str | None = None
    decision_note: str | None = None


@dataclass
class ImportProposal:
    name: str
    entry_type: str
    description: str
    fields: dict[str, str | bytes]
    environment: str | None = None
    retired: bool = False
    older_version_of: str | None = None
    source_file: str = ""
    metadata: dict[str, str] = field(default_factory=dict)


@dataclass
class ImportResult:
    created: list[str] = field(default_factory=list)
    updated: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    retired: list[str] = field(default_factory=list)
