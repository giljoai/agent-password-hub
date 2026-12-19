# GiljoAI Agent Password Hub — Owner HTTP API contract (API v1)

Base path: `/api/v1`. All responses, including errors, carry
`Cache-Control: no-store` (plus `Pragma: no-cache`,
`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
`Referrer-Policy: no-referrer`).

## Errors

Structured JSON body for every error:

```json
{
  "error": {
    "code": "NOT_FOUND",
    "message": "Entry not found",
    "details": {}
  }
}
```

Request validation errors never echo submitted values. `details.fields` contains
only `loc`, `msg`, and `type`.

| Code | HTTP | Meaning |
|---|---|---|
| `HUB_LOCKED` | 423 | Vault is locked; unlock first |
| `VALIDATION_ERROR` / `UNKNOWN_TYPE` | 400 | Bad input or unknown entry type |
| `CONFIRM_REQUIRED` | 400 | Import was not explicitly confirmed |
| `AUTH_FAILED` | 401 | Missing/invalid session or wrong password |
| `REAUTH_REQUIRED` | 401 | Fresh authentication needed for this action |
| `RECOVERY_FAILED` | 400 | Invalid recovery key |
| `TOKEN_INVALID` | 401 | Invalid/revoked agent bearer token |
| `CSRF_FAILED` | 403 | Missing or wrong `X-CSRF-Token` |
| `FORBIDDEN` | 403 | Non-loopback bootstrap/clean-host restore |
| `NOT_FOUND` | 404 | Entry, field, token or import proposal not found |
| `CONFLICT` | 409 | Stale `expected_revision` (message `wrong revision: the current revision is N`) or state conflict |
| `DUPLICATE_NAME` | 409 | Case-insensitive entry name already exists |
| `ALREADY_CONFIGURED` | 409 | Bootstrap attempted on an existing vault |
| `RATE_LIMITED` | 429 | Login rate limit exceeded |
| `PAYLOAD_TOO_LARGE` | 413 | Request/upload exceeds the body limit |
| `LINK_GONE` | 410 | One-time fetch link expired/used/wrong address |
| `BACKUP_WRONG_KEY` / `BACKUP_CORRUPT` / `BACKUP_FAILED` | 400 | Backup key or file problem; data untouched |
| `IMPORT_ERROR` | 400 | Import failure |
| `INSECURE_KEY_FILE` | 400 | Key file mode is not 0600 |
| `HUB_ERROR` | 500 | Unexpected internal error (generic message) |
| `HOST_MISMATCH` | 400 | Request target is outside the entry base URL host |
| `REDIRECT_REFUSED` | 400 | Upstream attempted an HTTP redirect (not followed) |
| `WRITES_NOT_ALLOWED` | 403 | Non-GET/HEAD call when `allow_writes` is off |
| `HEADER_OVERRIDE_REFUSED` | 400 | Caller tried to override credential header/param or set `Host` |
| `SUDO_NOT_ALLOWED` | 403 | `sudo=true` when `allow_sudo` is off |
| `HOST_KEY_CHANGED` | 409 | SSH host key differs from pinned key; owner must accept |
| `HOST_KEY_UNVERIFIED` | 409 | No pinned SSH host key yet; owner must run Test connection first |
| `BAD_KEY_FORMAT` | 400 | Private key could not be parsed |
| `PASSPHRASE_PROTECTED_KEY` | 400 | Private key needs a passphrase; unsupported |
| `OPERATION_FAILED` | 502 | Upstream API/SSH operation failed (generic message) |
| `OPERATION_TIMEOUT` | 504 | Upstream API/SSH operation timed out |
| `HUB_MODE_NOT_ALLOWED` | 403 | Entry is not enabled for hub-mode operations |

## Authentication and sessions

- Owner endpoints require the `gph_session` cookie. Mutating requests also require
  header `X-CSRF-Token` matching the token returned when the session was created
  (also mirrored in the readable `gph_csrf` cookie).
- Cookies are `HttpOnly` (session only), `Secure`, `SameSite=Lax`.
- Order: `GET /auth/status`, `POST /auth/unlock`, `POST /auth/unlock-keyfile`.
- Fresh-authentication endpoints (`REAUTH_REQUIRED` after the re-auth age, default
  300 s): `POST /entries/{id}/reveal`, `GET /entries/{id}/versions`,
  `POST /entries/{id}/versions/restore`, `GET /backup`,
  `POST /backup/restore` (when a vault exists), `POST /auth/change-password`.
- `POST /auth/reauth` `{ "password": "..." }` refreshes fresh authentication for the
  current session.
- Sessions are persisted against `Vault.session_epoch`; lock, unlock and recovery
  bump the epoch and end existing sessions. Recovery additionally locks the vault.

### Bootstrap (loopback only)

`GET /bootstrap/status` → `{configured, locked, bootstrap_allowed}`

`POST /bootstrap` `{ "password": "...", "confirm_recovery_key_stored": true }` → 201
`{configured, recovery_key, recovery_key_shown_once, locked}`. Allowed only from
loopback while no database exists; the recovery key is returned once.

### Auth routes

| Route | Request | Response |
|---|---|---|
| `POST /auth/unlock` | `{password}` | `{authenticated, csrf_token, session}` + cookies |
| `POST /auth/unlock-keyfile` | none | same; uses configured key-file path |
| `POST /auth/reauth` | `{password}` | `{reauthenticated, reauth_at}` |
| `POST /auth/change-password` | `{old_password, new_password}` (fresh+CSRF) | `{changed}` |
| `POST /auth/recover` | `{recovery_key, new_password}` | `{recovered, recovery_key, recovery_key_shown_once, sessions_ended, locked}` + cookies cleared |
| `POST /auth/lock` | CSRF | `{locked}` + cookies cleared |
| `POST /auth/logout` | CSRF | `{authenticated: false}` + cookies cleared |
| `GET /auth/status` | none | `{configured, locked, authenticated, reauth_required, bootstrap_allowed}` |

## Entries

Field values are `text` strings or `base64` bytes (`value_encoding` reports which).
List responses never include field values.

| Route | Notes |
|---|---|
| `GET /entry-types` | Entry type catalog for the type-driven form |
| `GET /entries?include_retired=bool` | Metadata only; no values |
| `POST /entries` | Create; returns redacted entry (secret values null) |
| `GET /entries/{id}` | Detail; plain values visible, secret values null |
| `PATCH /entries/{id}` | Requires `expected_revision`; blank/omitted secret value keeps current |
| `POST /entries/{id}/retire` | `{expected_revision}` |
| `POST /entries/{id}/reveal` | Fresh+CSRF; `{field}` → `{entry_id, field, kind, value, value_encoding}` |
| `GET /entries/{id}/versions?field=label` | Fresh auth; secret field version history |
| `POST /entries/{id}/versions/restore` | Fresh+CSRF; `{field_label, version, expected_revision}` |

Create/update body: `name`, `entry_type`, `fields` (`label`, optional `kind`,
`value` or `value_base64`, optional `description`), `aliases`, `description`,
`usage_notes`, `environment`, `allowed_modes` (`hub`/`fetch`/`owner_only`),
`allowed_token_ids`, plus update flags `clear_environment`,
`clear_allowed_token_ids`, `remove_fields`.

## Operations

All mutations require the session cookie, `X-CSRF-Token`, and `expected_revision`
where shown. Secret values (private keys, sudo passwords) are never returned. Key
material is only accepted on import; the generated key response contains the public
key and a copyable instruction.

| Route | Request | Response |
|---|---|---|
| `POST /entries/{id}/ssh/generate-key` | CSRF `{expected_revision}` | `{entry, public_key, algorithm, fingerprint, copyable_instruction, revision}` |
| `POST /entries/{id}/ssh/import-key` | CSRF `{expected_revision, private_key}` | `{entry, public_key, algorithm, fingerprint, copyable_instruction, revision}`; passphrase-protected keys return `PASSPHRASE_PROTECTED_KEY` with an explanation |
| `POST /entries/{id}/ssh/test-connection` | CSRF | `{entry, host, port, username, host_key_fingerprint, verified_at, ok}`; records/verifies the host key or returns a structured error |
| `GET /entries/{id}/ssh/host-key` | session | `{entry, pinned, fingerprint?, accepted_at?, verified_at?, pending, pending_fingerprint?}` |
| `POST /entries/{id}/ssh/accept-host-key` | CSRF | `{entry, fingerprint, accepted_at}` for a pending changed host key |
| `PATCH /entries/{id}/api-settings` | CSRF `{expected_revision, base_url?, attach_mode?, header_name?, header_prefix?, query_param_name?, username?, allow_writes?}` | `{entry, api_settings}`; API entries only; header mode requires `header_name`; base values are validated |
| `PATCH /entries/{id}/ssh-settings` | CSRF `{expected_revision, allow_sudo?, sudo_password?, linked_ssh_entry?}` | `{entry, ssh_settings}`; `allow_sudo`/`sudo_password` apply to SSH access entries (blank password keeps the current value), `linked_ssh_entry` applies to sudo/Linux admin entries and must name an active SSH access entry (stored as `machine`) |
| `POST /entries/{id}/api-call` | CSRF `{field?, method?, path?, query?, headers?, body?}` | Hub `call_api` result `{status, headers, body, truncated}`; secrets redacted |
| `POST /entries/{id}/ssh-run` | CSRF `{command, sudo?, timeout_seconds?}` | Hub `ssh_run` result `{exit_code, stdout, stderr, truncated}`; secrets redacted |

## Tokens and activity

| Route | Notes |
|---|---|
| `GET /tokens` | Metadata only; never the hash or raw token. Each token includes derived `entry_scope` and persisted `entry_limit` |
| `POST /tokens` | `{name, entry_scope?, entry_limit?, grants?}` → `{token, raw_token, raw_token_shown_once}` |
| `POST /tokens/{id}/revoke` | Revokes the token |
| `GET /activity?limit=1..1000` | Activity log; never values or command output |

`entry_scope` is `selected_only` or `all_active`. Omitted scope with an
omitted, null or empty `entry_limit` creates a restrictive selected-only token
with no entries (persisted as `[]`); a non-empty `entry_limit` means
selected-only with exactly that list. Explicit `all_active` persists SQL NULL
and rejects a non-empty `entry_limit`. Existing stored values are not migrated:
SQL NULL reads as `all_active`, `[]` as selected-only none, and a non-empty
legacy list stays exactly as stored. The same reciprocal token/entry scope and
owner-only rules bound the agent's discovery (hidden by default; owner Settings
`show_owner_only_metadata` permits only in-scope metadata and plain values), hub, fetch and entry-target
maintenance access; legacy maintenance grants are preserved but now also
respect the reciprocal scope.

## Settings

`GET /settings` → `{settings: {server_instructions, link_lifetime_seconds,
address_binding_enabled, limits, link_lifetime_min_seconds,
link_lifetime_max_seconds, key_file: {enabled, path, configured_path},
unattended_start_explanation, key_file_explanation}}`.

`PATCH /settings` accepts any subset of `server_instructions`,
`link_lifetime_seconds` (15–300), `address_binding_enabled`, `limits`,
`key_file_enabled`, `key_file_path`. Enabling the key file writes the key file and
records it for unattended unlock; disabling removes it.

## Backup and restore

- `GET /backup` (fresh auth) → `application/octet-stream` encrypted backup file
  with `Content-Disposition: attachment`.
- Backup format `gph-backup` version 1. New backups store an authenticated
  `outer_digest` (SHA-256 of the canonical outer metadata: format, version,
  schema_version and both key envelopes) inside the AEAD payload, binding both
  envelopes and the header to the encrypted payload. Legacy version 1 backups
  without `outer_digest` remain restorable: the selected credential proves its
  own key envelope and the payload; the unused envelope is structurally
  validated but not cryptographically proven. Unsupported versions, newer schema
  versions, malformed/corrupt payloads and tampered metadata are rejected with
  sanitized structured errors (`BACKUP_FAILED`, `BACKUP_WRONG_KEY`,
  `BACKUP_CORRUPT`).
- `POST /backup/restore`:
  - Multipart: part `file` plus form fields `password` or `recovery_key`; an
    existing target also requires form field `confirm=1`.
  - Raw: `Content-Type: application/octet-stream` body plus header
    `X-Backup-Password` or `X-Backup-Recovery-Key`; an existing target also
    requires header `X-Backup-Confirm: 1`.
  - With an existing vault (target database or keyring file present): requires
    fresh owner auth, CSRF and explicit confirmation; missing confirmation
    returns `CONFIRM_REQUIRED` before any staging, locking or replacement. The
    target state is rechecked after the awaited upload and immediately before
    locking/swapping.
  - On a clean host: allowed only from loopback; no confirmation is required,
    and installation is no-clobber: if a target database or keyring appears
    concurrently during staging or commit, the restore refuses
    (`CONFIRM_REQUIRED`) and preserves the newly created pair.
  - The backup is authenticated, rebuilt into a staged SQLCipher database and
    verified before any destination swap: `cipher_integrity_check`,
    `integrity_check`, `foreign_key_check`, schema version, required tables and
    full row-content preservation (tokens, scope forms, grants, revisions,
    fields/versions, invalidations). Restore clears transient `owner_sessions`
    and one-time `fetch_links` rows and permanently invalidates every restored
    deposit ticket while keeping deposit history. Older valid backups are
    migrated to the current schema and accepted.
  - Success locks the vault, ends sessions, and returns
    `{restored: true, locked: true, sessions_ended: true}`. Validation, wrong
    key, corrupt backup or staging failures leave existing files and the live
    unlocked vault/sessions unchanged and return a structured error. A swap
    failure after locking returns honest details (`vault_locked`,
    `sessions_ended`); if automatic rollback cannot complete, recovery
    snapshots are retained beside the target when any existed and the error
    says so (`details.rollback_complete=false`, with `snapshots_retained`).
    The two-file replacement is not claimed to be crash-atomic.
- Private offline CLI (interactive TTY, hidden input, no secret argv/env):
  - `python -m password_hub.backup_cli verify BACKUP`
  - `python -m password_hub.backup_cli restore BACKUP TARGET [--replace]`
  - `verify` stages only in a system temporary directory and never touches a
    target file or live vault. `restore` refuses an existing database/keyring
    unless `--replace` plus typed `REPLACE` confirmation is given; a clean target
    needs no confirmation or web session, and installs no-clobber so files that
    appear during the secret prompt are refused and preserved.

## Import

- `POST /import/propose` (CSRF):
  - JSON `{ "directory": "/path" }` scans a directory.
  - JSON `{ "files": ["/path/a", "/path/b"] }` scans explicit files.
  - Multipart with `files` (one or more uploads) writes temporary copies,
    scans them, then removes the copies. Source files are never modified.
  - Response: `{import_id, proposals: [...]}` with values redacted
    (first/last two characters and length). Proposals expire after the configured
    TTL; the raw values stay server-side.
- `POST /import/{import_id}/confirm` (CSRF) `{ "confirm": true }` applies the
  cached proposals and returns `{created, updated, skipped, retired}`.
  `confirm: false` returns `CONFIRM_REQUIRED` and writes nothing.

## Sharing state with MCP and fetch routers

`create_app(...)` exposes shared services on `app.state.hub` and mirrored
attributes: `vault`, `settings`, `sessions`, `fetch_links`, `fetch_limiter`,
`login_limiter`, `config`. Pass additional routers with
`create_app(extra_routers=[router])` or call `app.include_router(router)`.
`create_app_from_env` reads `GPH_DB_PATH`, optional `GPH_KEY_FILE_PATH`, and
`GPH_SECURE_COOKIES`.
