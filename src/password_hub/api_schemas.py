"""Pydantic request schemas for the owner API (API v1)."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


class ApiModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class BootstrapRequest(ApiModel):
    password: str
    confirm_recovery_key_stored: bool = False


class UnlockRequest(ApiModel):
    password: str


class ReauthRequest(ApiModel):
    password: str


class ChangePasswordRequest(ApiModel):
    old_password: str
    new_password: str


class RecoverRequest(ApiModel):
    recovery_key: str
    new_password: str


class FieldInput(ApiModel):
    label: str
    kind: Literal["secret", "plain"] | None = None
    value: str | None = None
    value_base64: str | None = None
    description: str | None = None


class EntryCreateRequest(ApiModel):
    name: str
    entry_type: str
    fields: list[FieldInput] = Field(default_factory=list)
    aliases: list[str] = Field(default_factory=list)
    description: str = ""
    usage_notes: str = ""
    environment: str | None = None
    allowed_modes: list[Literal["hub", "fetch", "owner_only"]] | None = None
    allowed_token_ids: list[str] | None = None
    state: Literal["active", "retired"] = "active"
    # "Ask me first": the owner allows each agent use on the website.
    ask_first: bool | None = None


class EntryUpdateRequest(ApiModel):
    expected_revision: int
    name: str | None = None
    aliases: list[str] | None = None
    description: str | None = None
    usage_notes: str | None = None
    environment: str | None = None
    clear_environment: bool = False
    allowed_modes: list[Literal["hub", "fetch", "owner_only"]] | None = None
    allowed_token_ids: list[str] | None = None
    clear_allowed_token_ids: bool = False
    fields: list[FieldInput] | None = None
    remove_fields: list[str] | None = None
    ask_first: bool | None = None


class ExpectedRevisionRequest(ApiModel):
    expected_revision: int


class RevealRequest(ApiModel):
    field: str


class RestoreVersionRequest(ApiModel):
    field_label: str
    version: int
    expected_revision: int


class TokenCreateRequest(ApiModel):
    name: str
    entry_scope: Literal["selected_only", "all_active"] | None = None
    entry_limit: list[str] | None = None
    # Default-off maintenance scopes explicitly granted at creation.
    grants: list[Literal[
        "create_entry",
        "update_entry_metadata",
        "rotate_secret",
        "request_retirement",
    ]] | None = None
    # Null or omitted: the token never ends.
    expires_in_days: Literal[30, 90] | None = None


class TokenEndUpdateRequest(ApiModel):
    """A new end, counted from now. Null means never, so the field is required."""

    expires_in_days: Literal[30, 90] | None


class TokenRenameRequest(ApiModel):
    name: str


class TokenEntriesUpdateRequest(ApiModel):
    """All active entries, or a selected list. An empty list selects none."""

    entry_scope: Literal["selected_only", "all_active"]
    entry_limit: list[str] | None = None


class EntryDeleteRequest(ApiModel):
    """Only a retired entry can go. The exact name is the owner's confirmation."""

    expected_revision: int
    confirm_name: str


class TokenGrantsUpdateRequest(ApiModel):
    """Grant or revoke maintenance scopes for one token; omitted scopes stay as-is."""

    grants: dict[str, bool]


class RetirementDecisionRequest(ApiModel):
    approve: bool
    note: str | None = None


class SettingsUpdateRequest(ApiModel):
    show_owner_only_metadata: bool | None = None
    server_instructions: str | None = None
    link_lifetime_seconds: int | None = None
    address_binding_enabled: bool | None = None
    limits: dict[str, int] | None = None
    key_file_enabled: bool | None = None
    key_file_path: str | None = None


class ImportProposeRequest(ApiModel):
    directory: str | None = None
    files: list[str] | None = None

    @model_validator(mode="after")
    def _exactly_one_source(self) -> ImportProposeRequest:
        has_dir = bool(self.directory)
        has_files = bool(self.files)
        if has_dir == has_files:
            raise ValueError("Provide exactly one of directory or files")
        return self


class BackupNowRequest(ApiModel):
    confirm_folder: bool = False


class ImportConfirmRequest(ApiModel):
    confirm: bool = False


class SshImportKeyRequest(ApiModel):
    expected_revision: int
    private_key: str


class ApiSettingsUpdateRequest(ApiModel):
    expected_revision: int
    base_url: str | None = None
    attach_mode: Literal["bearer", "basic", "header", "query"] | None = None
    header_name: str | None = None
    header_prefix: str | None = None
    query_param_name: str | None = None
    username: str | None = None
    allow_writes: bool | None = None


class SshSettingsUpdateRequest(ApiModel):
    expected_revision: int
    allow_sudo: bool | None = None


class ApiCallRequest(ApiModel):
    field: str | None = None
    method: str = "GET"
    path: str = "/"
    query: dict[str, Any] | None = None
    headers: dict[str, str] | None = None
    body: str | None = None


class SshRunRequest(ApiModel):
    command: str
    sudo: bool = False
    timeout_seconds: float | None = None
