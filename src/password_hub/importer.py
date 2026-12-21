"""Import engine for existing credential folders.

Parsing and previewing never write anything. Only apply(confirm=True) writes, and
source files are opened read-only and never modified or deleted.
"""

from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path
from typing import Any

from .entries import MAX_VALUE_BYTES, EntryStore
from .errors import ImportError_, NotFoundError, ValidationError, VaultDiskError
from .models import ImportProposal, ImportResult
from .types import get_type

SECRET_KEY_HINTS = ("pass", "token", "secret", "key", "code", "credential", "private")
ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
RETIRED_DIR_NAMES = {"_retired"}
BINARY_CREDENTIAL_SUFFIXES = {
    ".json",
    ".key",
    ".pem",
    ".pub",
    ".der",
    ".pfx",
    ".p12",
    ".crt",
    ".cer",
}


def redact_value(value: str | bytes) -> str:
    """Preview form: first and last two characters plus length, never the full value."""
    length = len(value)
    if isinstance(value, bytes):
        if length <= 4:
            return f"{'*' * length} (binary len {length})"
        return f"{value[:2].hex()}…{value[-2:].hex()} (binary len {length})"
    if length <= 4:
        return f"{'*' * length} (len {length})"
    return f"{value[:2]}…{value[-2:]} (len {length})"


def _is_secret_key(key: str) -> bool:
    low = key.lower()
    return any(h in low for h in SECRET_KEY_HINTS)


def _parse_env(text: str) -> tuple[dict[str, str], dict[str, str], str]:
    fields: dict[str, str] = {}
    descriptions: dict[str, str] = {}
    entry_desc_parts: list[str] = []
    pending_comments: list[str] = []
    seen_key = False
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            pending_comments = []
            continue
        if line.startswith("#"):
            comment = line.lstrip("#").strip()
            pending_comments.append(comment)
            if not seen_key and not fields:
                entry_desc_parts.append(comment)
            continue
        if "=" not in line:
            pending_comments = []
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        if key.startswith("export "):
            key = key[len("export ") :].strip()
        if not ENV_NAME_RE.match(key):
            pending_comments = []
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = value[1:-1]
        fields[key] = value
        if pending_comments:
            descriptions[key] = " ".join(pending_comments)
        pending_comments = []
        seen_key = True
    return fields, descriptions, " ".join(entry_desc_parts)


def _name_from_path(path: Path, root: Path | None, retired: bool) -> tuple[str, bool]:
    name = path.name
    is_retired = retired
    if name.endswith(".bak"):
        name = name[:-4]
        is_retired = True
    if path.parent and path.parent.name in RETIRED_DIR_NAMES:
        is_retired = True
    if root is not None:
        rel = path.relative_to(root)
        if any(part in RETIRED_DIR_NAMES for part in rel.parts[:-1]):
            is_retired = True
    clean = name
    return clean, is_retired


def _type_for(path: Path, text: str, env_fields: dict[str, str] | None) -> str:
    low_name = path.name.lower()
    if low_name.endswith(".bak"):
        low_name = low_name[:-4]
    blob = (path.name + " " + text[:200]).lower()
    if "recovery" in low_name or "backup codes" in low_name or "backup_codes" in low_name:
        return "recovery_codes"
    if low_name.endswith(".json"):
        return "file_credential"
    if low_name.endswith(".pub"):
        return "ssh_access"
    if low_name.endswith(".key") or low_name.endswith(".pem") or "ssh_" in low_name:
        return "ssh_access"
    if low_name.endswith(".txt"):
        if "recovery" in blob or "backup codes" in blob:
            return "recovery_codes"
        return "secure_note"
    if low_name.endswith(".env"):
        if env_fields and any(
            k.lower() in {"token", "api_key", "apikey", "secret"} for k in env_fields
        ):
            return "api_key_or_token"
        return "other"
    if "ssh" in low_name:
        return "ssh_access"
    return "other"


def _proposal_for(path: Path, root: Path | None, raw_text: str) -> ImportProposal:
    name, retired = _name_from_path(path, root, False)
    low_name = path.name.lower()
    effective = low_name[:-4] if low_name.endswith(".bak") else low_name
    source_name = path.name
    older_version_of: str | None = None
    if low_name.endswith(".bak"):
        older_version_of = name
        retired = True
    elif retired:
        older_version_of = None

    fields: dict[str, str | bytes] = {}
    metadata: dict[str, str] = {"source_file": source_name}
    description = ""
    entry_type: str

    if effective.endswith(".env"):
        env_fields, descriptions, entry_desc = _parse_env(raw_text)
        entry_type = _type_for(path, raw_text, env_fields)
        spec = get_type(entry_type)
        for fs in spec.fields:
            if fs.required and fs.label not in env_fields:
                if entry_type == "api_key_or_token" and fs.label == "token":
                    candidate = next(
                        (v for k, v in env_fields.items() if _is_secret_key(k)),
                        "",
                    )
                    fields[fs.label] = candidate
                elif fs.default is not None:
                    fields[fs.label] = fs.default
                else:
                    fields[fs.label] = ""
                metadata[f"kind:{fs.label}"] = fs.kind
        for k, v in env_fields.items():
            fields[k] = v
            if k in descriptions:
                metadata[f"desc:{k}"] = descriptions[k]
            metadata[f"kind:{k}"] = "secret" if _is_secret_key(k) else "plain"
        description = entry_desc
    elif effective.endswith(".json"):
        entry_type = "file_credential"
        fields = {"file": raw_text, "description": name}
        metadata["kind:file"] = "secret"
        metadata["kind:description"] = "plain"
        try:
            json.loads(raw_text)
        except Exception:
            metadata["warning"] = "invalid-json"
    elif effective.endswith(".pub"):
        entry_type = "ssh_access"
        fields = {
            "host": "",
            "port": "22",
            "username": "",
            "private_key": "",
            "public_key": raw_text,
        }
        metadata["kind:host"] = "plain"
        metadata["kind:port"] = "plain"
        metadata["kind:username"] = "plain"
        metadata["kind:private_key"] = "secret"
        metadata["kind:public_key"] = "plain"
    elif effective.endswith(".key") or effective.endswith(".pem") or "ssh_" in effective:
        entry_type = "ssh_access"
        fields = {
            "host": "",
            "port": "22",
            "username": "",
            "private_key": raw_text,
        }
        metadata["kind:host"] = "plain"
        metadata["kind:port"] = "plain"
        metadata["kind:username"] = "plain"
        metadata["kind:private_key"] = "secret"
        metadata["needs_owner_fields"] = "host,username"
    elif effective.endswith(".txt"):
        entry_type = _type_for(path, raw_text, None)
        if entry_type == "recovery_codes":
            fields = {"codes": raw_text}
            metadata["kind:codes"] = "secret"
        else:
            fields = {"note": raw_text}
            metadata["kind:note"] = "secret"
    else:
        entry_type = _type_for(path, raw_text, None)
        spec = get_type(entry_type)
        for fs in spec.fields:
            if fs.required:
                fields[fs.label] = fs.default or ""
                metadata[f"kind:{fs.label}"] = fs.kind
        if entry_type == "other":
            fields["note"] = raw_text
            metadata["kind:note"] = "secret"

    return ImportProposal(
        name=name,
        entry_type=entry_type,
        description=description,
        fields=fields,
        retired=retired or older_version_of is not None,
        older_version_of=older_version_of,
        source_file=source_name,
        metadata=metadata,
    )


def _binary_proposal(path: Path, root: Path | None, data: bytes) -> ImportProposal | None:
    low_name = path.name.lower()
    effective = low_name[:-4] if low_name.endswith(".bak") else low_name
    suffix = Path(effective).suffix
    if suffix not in BINARY_CREDENTIAL_SUFFIXES and "ssh_" not in effective:
        return None
    name, retired = _name_from_path(path, root, False)
    source_name = path.name
    older_version_of: str | None = None
    if low_name.endswith(".bak"):
        older_version_of = name
        retired = True
    metadata: dict[str, str] = {"source_file": source_name}
    fields: dict[str, str | bytes] = {}
    description = ""
    if effective.endswith(".json"):
        entry_type = "file_credential"
        fields = {"file": data, "description": name}
        metadata["kind:file"] = "secret"
        metadata["kind:description"] = "plain"
        metadata["warning"] = "invalid-json"
    elif effective.endswith(".pub"):
        entry_type = "ssh_access"
        fields = {
            "host": "",
            "port": "22",
            "username": "",
            "private_key": "",
            "public_key": data,
        }
        metadata["kind:host"] = "plain"
        metadata["kind:port"] = "plain"
        metadata["kind:username"] = "plain"
        metadata["kind:private_key"] = "secret"
        metadata["kind:public_key"] = "plain"
    elif effective.endswith((".key", ".pem")) or "ssh_" in effective:
        entry_type = "ssh_access"
        fields = {"host": "", "port": "22", "username": "", "private_key": data}
        metadata["kind:host"] = "plain"
        metadata["kind:port"] = "plain"
        metadata["kind:username"] = "plain"
        metadata["kind:private_key"] = "secret"
        metadata["needs_owner_fields"] = "host,username"
    else:
        entry_type = "file_credential"
        fields = {"file": data, "description": name}
        metadata["kind:file"] = "secret"
        metadata["kind:description"] = "plain"
    return ImportProposal(
        name=name,
        entry_type=entry_type,
        description=description,
        fields=fields,
        retired=retired or older_version_of is not None,
        older_version_of=older_version_of,
        source_file=source_name,
        metadata=metadata,
    )


def _read_regular_file(path: Path, root: Path | None) -> bytes | str:
    """The file's bytes, or the reason in plain words why the hub did not read it."""
    try:
        st = path.lstat()
    except OSError:
        return "the hub could not read it"
    if stat.S_ISLNK(st.st_mode):
        return "it is a link, not a file"
    if not stat.S_ISREG(st.st_mode):
        return "it is not a regular file"
    if root is not None:
        try:
            path.resolve().relative_to(root.resolve())
        except ValueError:
            return "it is outside the import folder"
    if st.st_size > MAX_VALUE_BYTES:
        return "it is bigger than 1 MB"
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError:
        return "the hub could not read it"
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            return "it is not a regular file"
        if fst.st_size > MAX_VALUE_BYTES:
            return "it is bigger than 1 MB"
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_VALUE_BYTES:
                return "it is bigger than 1 MB"
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def scan_paths(
    paths: list[Path],
    *,
    root: Path | None = None,
    skipped: list[tuple[str, str]] | None = None,
) -> list[ImportProposal]:
    """Proposals for the files. Each file the hub did not read goes to ``skipped``
    as (file name, reason), so the owner is told instead of left guessing."""
    proposals: list[ImportProposal] = []
    for path in sorted(paths):
        data = _read_regular_file(path, root)
        if isinstance(data, str):
            if skipped is not None:
                shown = path.relative_to(root) if root is not None else Path(path.name)
                skipped.append((str(shown), data))
            continue
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            proposal = _binary_proposal(path, root, data)
            if proposal is not None:
                proposals.append(proposal)
            continue
        proposals.append(_proposal_for(path, root, text))
    return proposals


def scan_directory(
    directory: Path, *, skipped: list[tuple[str, str]] | None = None
) -> list[ImportProposal]:
    dir_path = Path(directory)
    if not dir_path.is_dir():
        return []
    files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(dir_path, followlinks=False):
        base = Path(dirpath)
        dirnames[:] = sorted(
            d for d in dirnames if not (base / d).is_symlink()
        )
        for filename in sorted(filenames):
            files.append(base / filename)
    return scan_paths(files, root=dir_path, skipped=skipped)


def _kind_for(proposal: ImportProposal, label: str) -> str:
    explicit = proposal.metadata.get(f"kind:{label}")
    if explicit in {"secret", "plain"}:
        return explicit
    try:
        spec = get_type(proposal.entry_type)
    except ValidationError:
        return "secret"
    matched = next((fs for fs in spec.fields if fs.label == label), None)
    return matched.kind if matched is not None else "secret"


def preview(proposals: list[ImportProposal]) -> list[dict[str, Any]]:
    """Redacted preview for the owner; never contains full values."""
    out: list[dict[str, Any]] = []
    for p in proposals:
        preview_fields: dict[str, dict[str, Any]] = {}
        for label, value in p.fields.items():
            preview_fields[label] = {
                "redacted": redact_value(value),
                "length": len(value),
                "kind": _kind_for(p, label),
                "description": p.metadata.get(f"desc:{label}", ""),
            }
        out.append(
            {
                "name": p.name,
                "entry_type": p.entry_type,
                "description": p.description,
                "retired": p.retired,
                "older_version_of": p.older_version_of,
                "source_file": p.source_file,
                "fields": preview_fields,
            }
        )
    return out


def _field_dicts(p: ImportProposal) -> list[dict[str, Any]]:
    return [
        {
            "label": label,
            "kind": _kind_for(p, label),
            "value": value,
            "description": p.metadata.get(f"desc:{label}", ""),
        }
        for label, value in p.fields.items()
    ]


def apply_import(
    store: EntryStore, proposals: list[ImportProposal], *, confirm: bool = False
) -> ImportResult:
    if not confirm:
        raise ValidationError(
            "Import requires explicit confirmation; nothing was written",
            code="CONFIRM_REQUIRED",
        )
    result = ImportResult()
    # Active bases are always applied before retired material so a `.bak` or
    # `_retired` proposal can never suppress an active base entry of the same name.
    active = [p for p in proposals if not p.retired and not p.older_version_of]
    retired_material = [p for p in proposals if p.retired or p.older_version_of]

    for p in active:
        if not p.name.strip():
            result.skipped.append(p.name or p.source_file)
            continue
        try:
            existing = store.get_by_name(p.name)
        except NotFoundError:
            existing = None
        if existing is not None:
            result.skipped.append(p.name)
            continue
        try:
            entry = store.create(
                name=p.name,
                entry_type=p.entry_type,
                fields=_field_dicts(p),
                description=p.description,
                environment=p.environment,
                # Like every new entry: no tool can use it until the owner says so.
                allowed_token_ids=[],
                state="active",
            )
        except VaultDiskError:
            raise
        except Exception as exc:
            raise ImportError_(f"Failed to import {p.name}: {exc}") from exc
        result.created.append(entry.name)

    for p in retired_material:
        if not p.name.strip():
            result.skipped.append(p.name or p.source_file)
            continue
        target_name = p.older_version_of or p.name
        try:
            existing = store.get_by_name(target_name)
        except NotFoundError:
            existing = None
        if existing is not None:
            if not p.older_version_of and existing.state == "retired":
                result.skipped.append(p.name)
                continue
            changed = False
            for label, value in p.fields.items():
                if _kind_for(p, label) == "secret" and value not in ("", b""):
                    try:
                        if store.add_historical_version(
                            existing.id, field_label=label, value=value
                        ):
                            changed = True
                    except NotFoundError:
                        continue
            if changed:
                result.updated.append(existing.name)
            else:
                result.skipped.append(p.name)
            continue
        try:
            entry = store.create(
                name=p.name,
                entry_type=p.entry_type,
                fields=_field_dicts(p),
                description=p.description,
                environment=p.environment,
                # Like every new entry: no tool can use it until the owner says so.
                allowed_token_ids=[],
                state="retired",
            )
        except VaultDiskError:
            raise
        except Exception as exc:
            raise ImportError_(f"Failed to import {p.name}: {exc}") from exc
        result.retired.append(entry.name)
    return result
