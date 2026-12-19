"""Metadata-only forgiving search over active entries."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from .db import Database
from .models import Entry

_SEP_RE = re.compile(r"[\s_\-./]+")


def normalize(text: str) -> str:
    return _SEP_RE.sub(" ", text.casefold()).strip()


@dataclass
class SearchHit:
    entry: Entry
    score: int


class SearchIndex:
    def __init__(self, db: Database):
        self.db = db

    def _fields_for(self, entry_id: str) -> list[Any]:
        return self.db.query(
            "SELECT label, description, kind, value FROM fields WHERE entry_id = ?", (entry_id,)
        )

    def search(self, query: str, *, limit: int = 50) -> list[Entry]:
        q = normalize(query)
        rows = self.db.query("SELECT * FROM entries WHERE state = 'active'")
        if not q:
            q_tokens: list[str] = []
        else:
            q_tokens = [t for t in q.split(" ") if t]
        hits: list[SearchHit] = []
        for row in rows:
            name_n = normalize(row["name"])
            aliases = [normalize(a) for a in _load_json_list(row["aliases"])]
            field_rows = self._fields_for(row["id"])
            # Secret values are never indexed. Plain fields are agent-visible metadata.
            parts: list[str] = [
                normalize(row["name"]),
                normalize(row["description"]),
                normalize(row["usage_notes"]),
                *aliases,
            ]
            for f in field_rows:
                parts.append(normalize(f["label"]))
                parts.append(normalize(f["description"]))
                if f["kind"] == "plain" and f["value"]:
                    value = f["value"]
                    if isinstance(value, bytes):
                        value = value.decode("utf-8", errors="ignore")
                    parts.append(normalize(value))
            haystack = " | ".join(p for p in parts if p)
            if q:
                if q in name_n:
                    score = 100
                elif any(q in a for a in aliases):
                    score = 85
                elif q in haystack:
                    score = 60
                else:
                    score = 0
                    if q_tokens and all(tok in haystack for tok in q_tokens):
                        score = 40
                    elif q == "".join(q_tokens) and "".join(q_tokens) in haystack.replace(" ", ""):
                        score = 30
                if score == 0:
                    continue
                if name_n == q:
                    score += 20
                hits.append(SearchHit(_row_to_entry(row, field_rows), score))
            else:
                hits.append(SearchHit(_row_to_entry(row, field_rows), 0))
        hits.sort(key=lambda h: (-h.score, h.entry.name.casefold()))
        return [h.entry for h in hits[:limit]]


def _load_json_list(raw: str | None) -> list[str]:
    import json

    if not raw:
        return []
    return list(json.loads(raw))


def _row_to_entry(row: Any, field_rows: list[Any]) -> Entry:
    import json

    from .models import Field

    fields: list[Field] = []
    for f in field_rows:
        fields.append(
            Field(
                id="",
                label=f["label"],
                description=f["description"],
                kind=f["kind"],
                value=f["value"] if f["kind"] == "plain" else None,
                has_value=f["value"] is not None and f["value"] not in ("", b""),
            )
        )
    modes = {k for k, v in json.loads(row["allowed_modes"]).items() if v}
    return Entry(
        id=row["id"],
        name=row["name"],
        aliases=json.loads(row["aliases"]),
        type=row["type"],
        description=row["description"],
        usage_notes=row["usage_notes"],
        environment=row["environment"],
        allowed_modes=modes,
        state=row["state"],
        revision=int(row["revision"]),
        created_at=row["created_at"],
        updated_at=row["updated_at"],
        last_used_at=row["last_used_at"],
        last_used_by_token=row["last_used_by_token"],
        fields=fields,
        allowed_token_ids=(
            json.loads(row["allowed_token_ids"]) if row["allowed_token_ids"] else None
        ),
    )
