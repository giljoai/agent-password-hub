# Giljo Agent Password HUB — Owner HTTP API contract (API v1)

Base path: `/api/v1`. All responses, including errors, carry
`Cache-Control: no-store` (plus `Pragma: no-cache`,
`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
`Referrer-Policy: no-referrer`).

Contract version: 3.0.0. It removes `sudo_password` and `linked_ssh_entry` from
`PATCH /entries/{id}/ssh-settings` and `sudo_password_configured`,
`linked_ssh_entry` and `linked_ssh_entry_id` from its answer: the hub stores and
sends no sudo password. A request that still sends one of them is refused with
`VALIDATION_ERROR` and nothing is stored. Version 2.0.0 removed
`POST /auth/unlock-keyfile`, which returns 404. A key file opens the vault at
process start and never creates a session. The base path stays `/api/v1`.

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
| `HUB_LOCKED` | 423 | Vault is locked; unlock first. Also for a request that meets a lock |
| `DB_BUSY` | 503 | Another process is using the database; wait a moment and try again. A repeat is safe |
| `DISK_FULL` | 507 | The disk with the vault data is full, so the hub could not finish the request. A step before it, such as the other settings of the same request, can be saved. Reading, sign-out and Lock still work |
| `DISK_ERROR` | 500 | The hub could not read or write the vault data on its disk. Check the disk, then check if the last change was saved |
| `RESTORE_UNFINISHED` | 409 | An earlier restore did not finish and cannot be repaired; the vault stays locked |
| `DATABASE_MISSING` | 409 | Key data of an earlier vault is here without its database; no new vault is created |
| `ACTION_NOT_RECORDED` | 500 | An API call or SSH command was sent, but the hub could not complete its record. Check the result; do not repeat it first |
| `KEYS_NOT_SAVED` | 500 | Recovery or a password change could not save the new keys; nothing was changed |
| `VALIDATION_ERROR` / `UNKNOWN_TYPE` | 400 | Bad input or unknown entry type |
| `CONFIRM_REQUIRED` | 400 | Import was not explicitly confirmed |
| `AUTH_FAILED` | 401 | Missing/invalid session or wrong password |
| `REAUTH_REQUIRED` | 401 | Fresh authentication needed for this action |
| `RECOVERY_FAILED` | 400 | Invalid recovery key |
| `TOKEN_INVALID` | 401 | Invalid, revoked or ended agent bearer token |
| `TOKEN_REVOKED` | 403 | A revoked token cannot get permissions or a new end |
| `CSRF_FAILED` | 403 | Missing or wrong `X-CSRF-Token` |
| `FORBIDDEN` | 403 | Non-loopback bootstrap/clean-host restore |
| `NOT_FOUND` | 404 | Entry, field, token or import proposal not found |
| `CONFLICT` | 409 | Stale `expected_revision` (message `wrong revision: the current revision is N`) or state conflict |
| `DUPLICATE_NAME` | 409 | Case-insensitive entry name already exists |
| `ALREADY_CONFIGURED` | 409 | Bootstrap attempted on an existing vault |
| `RATE_LIMITED` | 429 | Login rate limit exceeded |
| `PAYLOAD_TOO_LARGE` | 413 | Request/upload exceeds the body limit: 64 MiB, or 2 MiB for a request without an owner session, such as sign-in or a deposit |
| `LINK_GONE` | 410 | One-time fetch link expired/used/wrong address |
| `BACKUP_WRONG_KEY` / `BACKUP_CORRUPT` / `BACKUP_FAILED` | 400 | Backup key or file problem; data untouched |
| `BACKUP_NOT_SAVED` | 500 | No new backup in the backup folder. `details.reason` and the message say why |
| `BACKUP_RUNNING` | 409 | Another backup is running |
| `BACKUP_OFF` | 409 | The deployment sets no backup folder |
| `IMPORT_ERROR` | 400 | Import failure |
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
| `APPROVAL_REQUIRED` | 403 | Agent tools only: the entry asks the owner first, and this call is not allowed yet |
| `APPROVAL_REFUSED` | 403 | Agent tools only: the owner refused this call |
| `APPROVAL_LIMIT` | 429 | Agent tools only: 20 requests of the token already wait for the owner |

## Authentication and sessions

- Owner endpoints require the `gph_session` cookie. Mutating requests also require
  header `X-CSRF-Token` matching the token returned when the session was created
  (also mirrored in the readable `gph_csrf` cookie).
- Cookies are `HttpOnly` (session only), `Secure`, `SameSite=Lax`.
- Order: `GET /auth/status`, `POST /auth/unlock`.
- Fresh-authentication endpoints (`REAUTH_REQUIRED` after the re-auth age, default
  300 s): `POST /entries/{id}/reveal`, `GET /entries/{id}/versions`,
  `POST /entries/{id}/versions/restore`, `GET /backup`,
  `POST /backup/restore` (when a vault exists), `POST /auth/change-password`.
- `POST /auth/reauth` `{ "password": "..." }` refreshes fresh authentication for the
  current session.
- `POST /auth/unlock` always checks the password, also when the vault is already
  open. On an open vault it creates a new session and leaves the others alone. The
  hub checks again after the password hash that no recovery, restore or password change
  replaced the password meanwhile. A recovery also ends a session that was just made.
- `POST /auth/lock` checks the session and CSRF token but writes nothing, so it also works
  while another process is writing to the database.
- `POST /auth/change-password` succeeds whenever the new password was saved, also if the
  activity record failed.
- `POST /auth/recover` returns the new recovery key whenever the new keys were saved,
  also if the activity record failed. The vault is always locked afterwards.
- Sessions are persisted against `Vault.session_epoch`. Lock and recovery end
  existing sessions. Recovery additionally locks the vault.
- Opening a locked vault, by password or by key file at process start, deletes all
  stored sessions. Every restart therefore needs a new `POST /auth/unlock`. Agent
  tokens are not affected.

### Bootstrap (loopback only)

`GET /bootstrap/status` → `{configured, locked, bootstrap_allowed, blocked_by}`

`blocked_by` is null, `RESTORE_UNFINISHED` or `DATABASE_MISSING`. While it has a code,
`configured` is true and `bootstrap_allowed` is false. `POST /bootstrap`,
`/auth/unlock`, `/auth/recover` and `/backup/restore` then return that code.

`POST /bootstrap` `{ "password": "...", "confirm_recovery_key_stored": true }` → 201
`{configured, recovery_key, recovery_key_shown_once, locked}`. Allowed only from
loopback while no database exists; the recovery key is returned once.

### Auth routes

| Route | Request | Response |
|---|---|---|
| `POST /auth/unlock` | `{password}` | `{authenticated, csrf_token, session}` + cookies |
| `POST /auth/reauth` | `{password}` | `{reauthenticated, reauth_at}` |
| `POST /auth/change-password` | `{old_password, new_password}` (fresh+CSRF) | `{changed}` |
| `POST /auth/recover` | `{recovery_key, new_password}` | `{recovered, recovery_key, recovery_key_shown_once, sessions_ended, locked}` + cookies cleared |
| `POST /auth/lock` | CSRF | `{locked}` + cookies cleared |
| `POST /auth/logout` | CSRF | `{authenticated: false}` + cookies cleared |
| `GET /auth/status` | none | `{configured, locked, authenticated, reauth_required, bootstrap_allowed, blocked_by}` |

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
`allowed_token_ids`, `ask_first` (bool, optional), plus update flags
`clear_environment`, `clear_allowed_token_ids`, `remove_fields`.

Every entry in a response has `ask_first` (bool): the "Ask me first" switch. It is
stored as the plain field `ask_first` with the value `true` or `false`, so it also
shows in `fields`. Omit it on update to keep it as it is.

## Approvals

For an entry with `ask_first` on, each agent use waits until the owner allows it.
`docs/mcp.md` describes the agent side. Owner calls such as `api-call` and `ssh-run`
are never held.

| Route | Request | Response |
|---|---|---|
| `GET /approvals` | session | `{requests, counts: {pending}}`. `requests` has the waiting ones first, oldest first, then the last 50 that are decided or ended, newest first |
| `POST /approvals/{id}/allow` | CSRF, no body | `{request}` with `status: "allowed"`. The agent can send the same call again one time within 5 minutes |
| `POST /approvals/{id}/refuse` | CSRF, no body | `{request}` with `status: "refused"` |

A request has `id`, `tool` (`call_api`, `ssh_run`, `use_secret` or `run_with_secret`),
`entry_id`, `entry_name`, `entry_revision`, `token_id`, `token_name`, `source_ip`,
`summary`, `status`, `created_at`, `decided_at`, `used_at`, `ended_at` and
`ended_reason`. `status` is `pending`, `allowed`, `used`, `refused` or `ended`.
`ended_reason` is `no_answer` (10 minutes without a decision), `not_used` (allowed but
not used within 5 minutes), `token` (the token was revoked or ended) or `entry` (the
entry was changed or retired). `summary` is the text for the owner: the command, the
request line with header names, the body size and the start of the body, or the field label. Known secret values
of the entry are replaced in it, and it is cut at 2000 characters. It never holds a
secret value by design, but it is text from an agent: show it as text only.

Allow or refuse for a request that is not `pending` any more returns `CONFLICT`. An
unknown id returns `NOT_FOUND`. The hub keeps the last 200 finished requests.

## Operations

All mutations require the session cookie, `X-CSRF-Token`, and `expected_revision`
where shown. Secret values (private keys) are never returned. Key
material is only accepted on import; the generated key response contains the public
key and a copyable instruction.

| Route | Request | Response |
|---|---|---|
| `POST /entries/{id}/ssh/generate-key` | CSRF `{expected_revision}` | `{entry, public_key, algorithm, fingerprint, copyable_instruction, revision}` |
| `POST /entries/{id}/ssh/import-key` | CSRF `{expected_revision, private_key}` | `{entry, public_key, algorithm, fingerprint, copyable_instruction, revision}`; passphrase-protected keys return `PASSPHRASE_PROTECTED_KEY` with an explanation |
| `POST /entries/{id}/ssh/test-connection` | CSRF | `{entry, host, port, username, host_key_fingerprint, verified_at, ok}`; records/verifies the host key or returns a structured error |
| `GET /entries/{id}/ssh/host-key` | session | `{entry, pinned, fingerprint?, accepted_at?, verified_at?, pending, pending_fingerprint?}` |
| `POST /entries/{id}/ssh/accept-host-key` | CSRF | `{entry, fingerprint, accepted_at}` for a pending changed host key |
| `PATCH /entries/{id}/api-settings` | CSRF `{expected_revision, base_url?, attach_mode?, header_name?, header_prefix?, query_param_name?, username?, allow_writes?}` | `{entry, api_settings}`; API entries only; header mode requires `header_name`; a blank optional value clears it (a blank `query_param_name` falls back to `api_key`); base values are validated |
| `PATCH /entries/{id}/ssh-settings` | CSRF `{expected_revision, allow_sudo?}` | `{entry, ssh_settings}` with `ssh_settings` = `{entry_type, allow_sudo}`; SSH access entries only. Any other field, also `sudo_password`, is refused |
| `POST /entries/{id}/api-call` | CSRF `{field?, method?, path?, query?, headers?, body?}` | Hub `call_api` result `{status, headers, body, truncated}`; secrets redacted |
| `POST /entries/{id}/ssh-run` | CSRF `{command, sudo?, timeout_seconds?}` | Hub `ssh_run` result `{exit_code, stdout, stderr, truncated}`; secrets redacted. `sudo` runs `sudo -n COMMAND` with no stdin and needs a passwordless sudo rule on the server |

## Tokens and activity

| Route | Notes |
|---|---|
| `GET /tokens` | Metadata only; never the hash or raw token. Each token includes derived `entry_scope` and persisted `entry_limit`, `expires_at` (UTC, null means never) and `state` (`active`, `expired` or `revoked`) |
| `POST /tokens` | `{name, entry_scope?, entry_limit?, grants?, expires_in_days?}` → `{token, raw_token, raw_token_shown_once}` |
| `PATCH /tokens/{id}/expiry` | `{expires_in_days}` → `{token}`. Sets a new end, counted from now, also after the token ended. The token value stays the same. A revoked token returns `TOKEN_REVOKED` |
| `POST /tokens/{id}/revoke` | Revokes the token |
| `GET /activity?limit=1..1000` | Activity log; never values or command output |

`expires_in_days` is `30`, `90` or null. Null means that the token never ends; on
create this is also the default, on `PATCH` the field is required. 30 days are exactly
30 x 24 hours. A token has ended when the time is equal to or later than `expires_at`.
These additions are backward compatible, so the API version does not change.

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
link_lifetime_max_seconds, key_file: {enabled, path, other_path, configured_path,
used_at_restart, last_start: {status, message}}, unattended_start_explanation,
key_file_explanation, key_file_lock_note, automatic_backup: {enabled, folder,
folder_state, needs_confirmation, last_good_at, last_error: {reason, message, at},
next_due_at, owner_only_files, warning}}}`.

| `key_file` field | Meaning |
|---|---|
| `enabled` | Automatic opening is on |
| `path` | Path saved by the owner, or null. While `enabled` is false, a key file can still be there |
| `other_path` | Second path where a key file can still be because a change stopped; normally null. The next save removes it |
| `configured_path` | Startup path from `GPH_KEY_FILE_PATH`, or null; settings never change it |
| `used_at_restart` | True when automatic opening is on and `path` is the startup path. It does not check the file. Also false if the folder does not answer within half a second |
| `last_start.status` | `opened`, `off`, `not_configured`, `file_missing`, `file_unsafe`, `wrong_key`, `insecure_mode`, `restore_unfinished`, `database_missing` or `error` |
| `last_start.message` | The same result as a plain sentence |

| `automatic_backup` field | Meaning |
|---|---|
| `enabled`, `folder` | On, and the path that the hub sees, if `GPH_BACKUP_DIR` is set. Read only |
| `folder_state` | `not_checked`, `ready` or `problem`, at the last check |
| `needs_confirmation` | The marker file is missing or different, or the vault was restored. The owner must confirm the folder |
| `last_good_at` | Time of the last good backup in this folder, or null. A newly confirmed folder starts with null. Downloads do not count |
| `last_error` | Why the last try failed, or null. `reason` is `folder_refused`, `folder_missing`, `folder_different`, `folder_unconfirmed`, `folder_no_access`, `folder_full`, `folder_hangs`, `stopped`, `file_damaged`, `vault_busy`, `vault_error` or `error` |
| `next_due_at` | Next planned try. Null while a backup hangs or after the task stopped |
| `owner_only_files` | False if the file system did not limit the last file to its owner |
| `warning` | The text of the warning on every signed-in page, or null |

`PATCH /settings` accepts any subset of `server_instructions`,
`link_lifetime_seconds` (15–300), `address_binding_enabled`, `limits`,
`key_file_enabled`, `key_file_path`. `key_file_path` is used only together with
`key_file_enabled: true`. Without it, the hub uses the saved path, then the startup
path.

- `key_file_enabled: true` writes the key file with mode 0600 and turns automatic
  opening on. If the saved path changes, the file at the earlier path is deleted.
- `key_file_enabled: false` turns it off first, then deletes the key file at the saved
  path. Another change that hangs cannot prevent that, or turn it on again. If the file
  cannot be deleted at that moment, the answer is `VALIDATION_ERROR`, and it says that
  automatic opening is off and where a key file can still be.
- A path that cannot be written, holds another file, or is not a normal file (a link,
  folder, pipe, socket or device) returns
  `VALIDATION_ERROR` and leaves the startup setting unchanged. So does an earlier
  key file that cannot be deleted during a path change, and a path whose folder is,
  contains or lies inside the backup folder. If another change of the key file does not
  end within 5 seconds, the answer is the same, and this request changes nothing there.
- If the file cannot be deleted while turning it off, automatic opening is off, but
  the response is `VALIDATION_ERROR` and names the file that the owner must delete.
- Other settings in the same request are saved before the key file is handled.

## Backup and restore

- `GET /backup` (fresh auth) → `application/octet-stream` encrypted backup file
  with `Content-Disposition: attachment`.
- `POST /backup/now` (CSRF) `{ "confirm_folder": false }` saves and checks a backup in the
  mounted backup folder → `{automatic_backup: {...}}` as in `GET /settings`. If the marker
  file is missing or different, or the vault was restored and no folder is confirmed yet, the answer is `CONFIRM_REQUIRED` and nothing is written.
  `confirm_folder: true` then accepts the folder that is mounted now.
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
    appear during the secret prompt are refused and preserved. If only the key data
    of an earlier vault is left, `restore --replace` replaces it with the keys from
    the backup.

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
`create_app_from_env` and `create_full_app_from_env` read `GPH_DB_PATH`, optional
`GPH_KEY_FILE_PATH` and `GPH_BACKUP_DIR`, and `GPH_SECURE_COOKIES`. They also make the one automatic
opening attempt. `create_app` and `create_full_app` never do. The backup thread runs only
with a backup folder (`AppConfig.backup_dir`) and only while the app runs.
