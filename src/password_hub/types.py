"""Entry type catalog loaded from the single data file."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

from .errors import ValidationError

DATA_FILE = Path(__file__).parent / "data" / "entry_types.json"


@dataclass(frozen=True)
class FieldSpec:
    label: str
    kind: str  # "secret" or "plain"
    required: bool = False
    description: str = ""
    default: str | None = None
    generate: bool = True


@dataclass(frozen=True)
class EntryType:
    name: str
    display_name: str
    fields: tuple[FieldSpec, ...]
    default_modes: dict[str, bool] = field(default_factory=dict)
    guidance: str = ""
    actions: tuple[str, ...] = ()
    command_templates: dict[str, str] = field(default_factory=dict)


@lru_cache(maxsize=1)
def _load() -> dict[str, EntryType]:
    raw: dict[str, Any] = json.loads(DATA_FILE.read_text(encoding="utf-8"))
    result: dict[str, EntryType] = {}
    for item in raw.get("types", []):
        specs = tuple(
            FieldSpec(
                label=f["label"],
                kind=f["kind"],
                required=bool(f.get("required", False)),
                description=f.get("description", ""),
                default=f.get("default"),
                generate=bool(f.get("generate", True)),
            )
            for f in item.get("fields", [])
        )
        result[item["name"]] = EntryType(
            name=item["name"],
            display_name=item["display_name"],
            fields=specs,
            default_modes=dict(item.get("default_modes", {})),
            guidance=item.get("guidance", ""),
            actions=tuple(item.get("actions", [])),
            command_templates=dict(item.get("command_templates", {})),
        )
    return result


def all_types() -> list[EntryType]:
    return list(_load().values())


def get_type(name: str) -> EntryType:
    catalog = _load()
    if name not in catalog:
        raise ValidationError(f"Unknown entry type: {name}", code="UNKNOWN_TYPE")
    return catalog[name]


def type_names() -> list[str]:
    return list(_load().keys())
