# Owner walkthrough — management website

This is the owner walkthrough for the server-rendered management website of
GiljoAI Agent Password Hub. The hub is a free community utility you run on your
own computer or private LAN. All values below
are synthetic. Never paste a real credential into this document or into a ticket.

Security limit, every time: the goal is preventing accidental disclosure in chats,
transcripts and logs. The design does not protect against a malicious agent with
shell access or a compromised endpoint.

## 1. Start the hub on loopback (first run)

From the repository root, start the full app on loopback with plain HTTP for local
use (cookies are not `Secure` when `GPH_SECURE_COOKIES=0`):

```bash
mkdir -p data
PYTHONPATH=src GPH_DB_PATH=data/vault.db GPH_SECURE_COOKIES=0 \
  .venv/bin/uvicorn --factory password_hub.app:create_full_app_from_env \
  --host 127.0.0.1 --port 8080
```

Open `http://127.0.0.1:8080/` in a browser on the hub host. When no database exists
the root redirects to `/setup`.

1. Enter a synthetic owner password (for example `correct horse battery staple`).
2. Tick **I understand the recovery key is shown once and I will store it offline.**
3. Select **Create hub**. The page shows the recovery key once at `/setup`
   (response is the once-only "Your recovery key" screen with a Copy button).
4. Copy the recovery key to an offline store now; it is not shown again.
5. Select **Continue to sign in**, enter the password and select **Sign in**. You
   land on `/entries`.

First-run setup is loopback-only. Opening `/setup` from another host shows "First-run
setup is only allowed from the server's loopback address" and posting it from a
non-loopback address returns HTTP 403.

## 2. Sign-in, lock, sign out and recovery

- Sign in: `/sign-in` with the owner password. Too many attempts return a rate-limit
  message; wait a minute.
- Lock: the **Lock** button in the top bar posts `/lock`, ends the session and locks
  the vault (`/sign-in`). The vault is locked on restart by default.
- Sign out: the **Sign out** button posts `/logout`; the vault stays unlocked in the
  running process, the session ends.
- Key-file unlock: when `GPH_KEY_FILE_PATH` points to an existing key file (or the
  key file was enabled from settings), `/sign-in` shows **Unlock with key file**.
  This is the opt-in unattended-start route; see section 11.
- Recovery: open `/recover` (also linked from sign-in). Enter the recovery key and a
  new owner password, select **Recover hub**. The page shows a new recovery key once,
  the vault is locked and all sessions end. Sign in with the new password. Existing
  entries and agent tokens are kept.

## 3. Entries list and search

`/entries` is the home page after sign-in. It lists name, type, environment, allowed
modes, updated time and last-used token. It never renders a secret value.

- **Search entries** filters the table as you type (name, aliases, description,
  usage notes, type, environment); the Filter button submits the same query to the
  server.
- **Type** and **Environment** dropdowns filter by type and by
  `production` / `sandbox` / `test` / `lab`.
- **Include retired** shows retired entries with a retired badge.
- A yellow banner at the top lists recent refused one-time fetch links
  (`link_refused` activity: time, outcome, source address). Full history is on
  `/activity`.

## 4. Add an entry of each of the 9 types

Select **Add entry** (`/entries/new`). Pick a type from the **Entry type** dropdown
first. The form then shows that type's fields, guidance text and default use modes;
other type field groups stay hidden and disabled.

Fill **Name**, optional aliases (one per line or comma separated), description,
agent usage notes, environment, **Allowed use modes** (`hub`, `fetch`,
`owner_only`; `owner_only` is exclusive) and optional **Allowed agent tokens**
(unchecked means all active tokens). Secret fields can take pasted text or a file
upload. Plain fields whose value looks like a secret show an inline warning and save
with a warning banner; move such values to a secret field.

Type drill (synthetic values):

1. **SSH access** (`ssh_access`) — host `host.example.test`, port `22`, username
   `deploy`, private key: paste `SYNTH_SSH_KEY_PLACEHOLDER` or leave it for Generate
   key on the detail page. Guidance: "SSH passwords are not supported. Use a key."
   Default mode: `hub`.
2. **Sudo / Linux admin** (`sudo_linux_admin`) — machine `host.example.test`,
   account `deploy`, password `SYNTH_SUDO_PASSWORD`. Guidance suggests a narrow
   passwordless sudo rule. Default mode: `hub`. Link the SSH entry on the detail
   page (section 5b).
3. **API key or token** (`api_key_or_token`) — service `Synthetic API`, base URL
   `https://api.example.test`, token `SYNTH_API_TOKEN`, attach mode `bearer` (or
   `basic` / `header` / `query`). Default modes: `hub`, `fetch`.
4. **Database** (`database`) — host `db.example.test`, port `5432`, database
   `synthetic`, username `app`, password `SYNTH_DB_PASSWORD`. Default: `fetch`.
5. **File credential** (`file_credential`) — secret `file`: upload a synthetic JSON
   file or paste `{"synthetic": true}`; description `Synthetic certificate`.
   Default: `fetch`.
6. **Website login** (`website_login`) — URL `https://login.example.test`,
   username `owner`, password `SYNTH_LOGIN_PASSWORD`. Guidance: agents cannot type
   this without seeing it; browser use is a later release; prefer an API token.
   Default: `owner_only` (all modes unchecked).
7. **Recovery codes** (`recovery_codes`) — codes (multi-line secret). Guidance: "For
   you only. Hidden from agents." Default: `owner_only`.
8. **Secure note** (`secure_note`) — note (secret text). Default: `owner_only`.
9. **Other** (`other`) — fill any custom rows (label, kind secret/plain, value,
   description); **Add another custom field** adds more rows. Default: `fetch`.

Select **Create entry**. You land on the entry detail page.

## 5. SSH entry: Generate key, Import key, Test connection, host key

Open an `ssh_access` entry detail page (`/entries/<id>`).

- **Generate key** calls `POST /api/v1/entries/<id>/ssh/generate-key` with the
  current revision. The hub creates an Ed25519 key pair, stores the private key as a
  secret and shows the public key and fingerprint only. A copyable agent instruction
  ("Add this public key to the authorized keys for user deploy ...") and **Copy
  public key** / **Copy agent instruction** buttons appear. Follow the numbered
  Setup guide: generate or import a key, add the public key to the account on the
  server, then Test connection.
- **Import key** takes a private key pasted into the textarea or chosen with the file
  picker and calls `POST /api/v1/entries/<id>/ssh/import-key`. Passphrase-protected
  keys are refused with an explanation; malformed keys are refused.
- **Test connection** calls `POST /api/v1/entries/<id>/ssh/test-connection`. It
  connects with key-only auth, runs `true` and pins the server host key, showing
  "Verified at ... · host key ...".
- **Refresh host key status** calls `GET /api/v1/entries/<id>/ssh/host-key` and
  prints the JSON status. The detail page header shows whether a host key is pinned
  with its fingerprint and verification time.
- Host-key acceptance: if a later connection presents a different host key, the hub
  refuses with `HOST_KEY_CHANGED` and records it as pending. The detail page shows a
  warning with the pending fingerprint and **Accept new host key**
  (`POST /api/v1/entries/<id>/ssh/accept-host-key`). Review the fingerprint out of
  band before accepting.
- **SSH operation settings**: tick **Allow sudo** and optionally enter a sudo
  password (sent on channel stdin, never in the command line; blank keeps the
  current value), then **Save SSH settings**
  (`PATCH /api/v1/entries/<id>/ssh-settings`).
- **Run an owner SSH command**: command plus optional **Run with sudo** submits
  `POST /api/v1/entries/<id>/ssh-run` and prints JSON `{exit_code, stdout, stderr,
  truncated}`. `ssh_run` requires a pinned host key; run Test connection first.
- Command templates for bash and PowerShell are shown and copyable. Fetch templates
  (`curl -fsS LINK | ssh-add -t 300 -`) apply only if you enable `fetch` on this
  entry.

### 5b. Sudo / Linux admin linked entry

On a `sudo_linux_admin` detail page, **Sudo / Linux admin** shows a **Linked SSH
access entry** dropdown listing active `ssh_access` entries. Pick one and select
**Save link** (`PATCH /api/v1/entries/<id>/ssh-settings` with `linked_ssh_entry`);
the choice is stored as the `machine` plain field. If no active SSH entry exists,
create one first.

## 6. API entry: settings, allow writes, call runner

On an `api_key_or_token` detail page, **API settings** saves to
`PATCH /api/v1/entries/<id>/api-settings`:

- **Base URL** — only this scheme/host may ever receive the token; redirects are not
  followed.
- **Attach mode** — `bearer`, `basic`, `header` or `query`. Choosing `query` shows a
  warning that query parameters can appear in server logs and browser history.
- **Custom header name** / **Header prefix** (header mode), **Query parameter name**
  (query mode, default `api_key`), **Basic auth username** (basic mode).
- **Allow writes (non-GET/HEAD)** checkbox — off by default; non-GET/HEAD calls are
  refused with `WRITES_NOT_ALLOWED` while off.

**Owner API call runner** calls `POST /api/v1/entries/<id>/api-call` with optional
secret field, method (default `GET`), path (default `/`), JSON query, JSON headers
and body. Results show `{status, headers, body, truncated}` with entry secret values
redacted.

## 7. Reveal, copy, version history and restore

On any entry detail page, secret fields show an empty box with **Reveal**, **Copy**
and **Version history**.

- **Reveal** calls `POST /api/v1/entries/<id>/reveal`. If the session needs fresh
  authentication (default 300 seconds), a **Confirm your password** dialog appears
  and calls `POST /api/v1/auth/reauth`; then the value is displayed. Revealed secret
  text is cleared again after 120 seconds. The value never appears in the page
  source, URL or list pages.
- **Copy** copies the currently displayed value (plain fields can be copied without
  Reveal).
- **Version history** calls `GET /api/v1/entries/<id>/versions?field=<label>` and
  lists previous secret versions (last 10). Each row has **Show** (hidden until
  chosen) and **Restore this version**
  (`POST /api/v1/entries/<id>/versions/restore` with the entry's current revision).
  The page reloads after restore.

## 8. Edit, stale-edit conflict, retire and reactivate

- **Edit** (`/entries/<id>/edit`) changes metadata, plain fields and secret fields
  (leave a secret blank to keep its current value; upload replaces a file field).
  The type is fixed at creation and shown disabled. Remove a field with its
  **Remove this field on save** checkbox.
- Each edit form carries the revision it was loaded with. An incorrect revision
  returns HTTP 409 with **wrong revision: the current revision is N**. Nothing is
  overwritten. The form reloads with the current revision so you can review it.
- **Retire entry** (confirmation dialog) posts `/entries/<id>/retire`; the entry
  becomes retired and agents no longer see it. On a retired entry the button becomes
  **Reactivate entry** (`/entries/<id>/reactivate`).

## 9. Agent tokens, entry permissions and MCP snippets

Open **Agent tokens → Connect an agent** and choose the harness you're
working in. Click **Copy setup prompt**, paste it into your agent's chat
and leave the panel open. When the agent asks, return to that panel and
click **Create agent token** directly below **Copy setup prompt**.

1. Review **Token name**. **Only entries I select** is the default; leaving
   it empty grants access to no entries.
   **All eligible entries, including future ones** also covers entries created later, subject to each
   entry's token restriction. Select **Check effective access** to see what the
   proposed token can discover, use, and maintain. On an entry's create or edit
   form, the same preview shows which tokens can access that entry. The preview
   does not save changes or show stored values.
   You can also tick any of the four
   **Entry maintenance permissions** under that fieldset. Every permission is off
   by default and each one is independent:
   - **Create entries** (`create_entry`) — the agent can ask for a one-time
     write-only deposit link to create a new typed entry.
   - **Update entry metadata** (`update_entry_metadata`) — edit aliases, description,
     usage notes and last-known IP only; routing fields, pins, modes, allowed tokens
     and secrets stay owner-only.
   - **Rotate secrets** (`rotate_secret`) — replace one secret field value through a
     one-time write-only deposit; the agent never reads the value.
   - **Request retirement** (`request_retirement`) — ask you to retire an entry; the
     entry stays active until you approve (see section 10b).
2. Select **Create token**. The new-token card shows the raw token once (stored only
   as a hash) with **Copy token**, the permissions granted for this token, plus
   configuration examples for **Hermes**, **Claude Code**, **Codex**, **OpenCode**
   and **Antigravity**. Enter the token once in the private window prepared by
   the agent. The OpenCode pairing helper requests consent for unencrypted
   account-only storage and a shared service restart. The agent enables one
   connection after trust and credentials are ready, then verifies curl trust and a search
   after a normal restart. Reloading `/tokens` never shows the raw token again.
3. **Existing tokens** lists name, entry-limit count, created, last used, status and
   a **Permissions** column with one toggle button per permission (`Name: on` /
   `Name: off`, `aria-pressed` reflects the state). Select a toggle to grant or
   revoke that single permission (`POST /tokens/<id>/grants`); the action takes
   effect on the agent's very next MCP call and is recorded as `grant_updated` in
   Activity. Revoked tokens show their permissions read-only and cannot be changed.
   **Revoke** (with confirmation) posts `/tokens/<id>/revoke`; harnesses using that
   token stop working.
4. How the agent uses a granted permission:
   - `create_entry` and `rotate_secret` return a short-lived single-use
     **write-only deposit URL** (`/deposit/<ticket>`). Secret values go in that
     deposit's request body once and are never returned in tool results; the
     ticket is bound to the token, source address, action, target and revision.
     Reposting, expiry, a revoked token or a revoked grant returns a uniform 410
     and is audited as `deposit_refused`.
   - `update_entry_metadata` changes only the allowlisted metadata and requires the
     entry's current revision; a stale revision is refused with `CONFLICT`.
   - `request_retirement` creates a pending request; nothing is retired until you
     approve it.
5. If a permission is revoked while a deposit ticket is still unspent, the ticket
   is invalidated permanently: granting the permission again does not revive it.

## 10. Activity and link-refused warnings

`/activity` shows time, token, entry, field, action, outcome and source address
only; values, command output and request bodies are never recorded. Use the
**Category** and **Outcome** filters (plus **Rows**, 1–1000) and select **Filter**
to narrow the table:

- **Permission changes** (`category=grants`, action `grant_updated`) — permission
  granted (`ok`) or revoked (`revoked`); the permission name is in the **Field**
  column.
- **Deposits and secret writes** (`deposit_issued`, `deposit_redeemed`,
  `deposit_refused`).
- **Agent entry changes** (`create_entry`, `update_entry_metadata`,
  `rotate_secret`) — success shown as `ok`, refusals as `denied`.
- **Retirement requests** (`retirement_requested`, `retirement_approved`,
  `retirement_rejected`).
- **Tokens** (`token_created`, `token_revoked`), **Agent access** (`search`, `get`,
  `call_api`, `ssh_run`, `use_secret`) and **One-time links** (`link_issued`,
  `link_redeemed`, `link_refused`).

`denied` and `revoked` rows are highlighted. `link_refused` rows are highlighted
and also summarized in the warnings banner on `/entries`. Actions also include
token creation/use, reveal, edits, import, SSH key generate/import, Test
connection, host-key acceptance, `call_api` and `ssh_run`.

## 10b. Retirement review queue

Agents holding `request_retirement` ask for an entry to be retired; the request
waits for you at `/retirement-requests` (also linked from the **Retirement**
navigation item). The entry detail page lists pending requests targeted at that
entry.

- Each request card shows the requester (`token_name`, source IP), the target
  entry and its recorded revision, the request time and the agent's reason.
- **Approve retirement** retires the entry (agents no longer see it; you can
  reactivate it later from the entry page) and marks the request `approved`.
- **Reject request** keeps the entry active and marks the request `rejected`.
  Both accept an optional note (`POST /retirement-requests/<id>/approve|reject`,
  CSRF-protected).
- **Stale requests**: approval is strict. If the entry was edited after the
  request was filed (revision changed), is no longer active, or the requesting
  token was revoked or lost the `request_retirement` permission, the card shows a
  **stale** badge and an explanation, **Approve** is disabled, and a forced
  approval POST returns HTTP 409 with "Stale request conflict: … Nothing was
  changed; the entry stays active and the request stays pending." Rejecting a
  stale request always works.

## 11. Settings

`/settings` covers:

- **Server instructions** — text sent to connecting MCP agents at initialization
  (default asks agents to search the hub first and never print fetched values).
- **One-time link lifetime** (15–300 seconds, default 60) and **Bind one-time links
  to the requesting source address** (on by default).
- **Limits** — `fetch_per_link_per_minute`, `fetch_per_ip_per_minute`,
  `login_per_ip_per_minute`, `call_api_body_limit_bytes`, `call_api_timeout_seconds`,
  `ssh_run_output_limit_bytes`, `ssh_run_timeout_seconds`.
- **Unattended start and key file** — explanation text plus **Enable key-file
  unlock** and **Key-file path**. Enabling writes the key file (mode 0600 enforced)
  and allows unlock from `/sign-in`; disabling removes it. The key file holds the
  raw database key; keep it outside the vault directory and never put the owner
  password in a compose file or image.
- **Change owner password** — current and new password, calls
  `POST /api/v1/auth/change-password` (fresh authentication may be requested).
- **Backup and restore** — **Download encrypted backup** calls `GET /api/v1/backup`
  and saves `password-hub-backup.gphbackup` (fresh authentication). To restore, pick
  the backup file, enter the backup password or recovery key, tick the confirmation
  ("restore locks the vault and ends sessions") and select **Restore backup**
  (`POST /api/v1/backup/restore`). On success you are sent to `/sign-in`. A wrong
  key or corrupt file leaves existing data untouched.
- **TLS certificate** — **Download local CA certificate** links to
  `/settings/ca-certificate`, which serves `tls/ca.crt` beside the database when the
  deployment generated one (trust it once per workstation; templates never use an
  insecure flag). When no generated CA exists the route returns a 404 page
  explaining that TLS certificate download is not available.

## 12. Import wizard

Open `/import`. Nothing is written until you review and tick confirmation; source
files are opened read-only and never modified or deleted.

1. Upload one or many files under **Upload files**, or point at a mounted directory
   under **Or point at a mounted read-only directory** (for example a synthetic
   folder containing `demo.env` and `notes.txt`), then select **Preview import**.
2. `/import/<id>` shows each proposal with a redacted value (first/last two
   characters plus length; the raw values stay server-side), source file and older-
   version note. For each proposal you can edit the entry name, change the entry
   type (retype), tick **Store as retired / older version material**, tick **Skip
   this proposal**, choose **Merge into another proposal**, or tick **Split into one
   entry per field** (Other entries with 2+ fields only).
3. Tick **Confirm import: write these entries** and select **Confirm import**. The
   result page lists created, updated, skipped and retired entries. Cancel returns to
   `/import` without writing.

`.bak` files and `_retired` directories are proposed as retired material, never as
new active entries.

## Check commands

```bash
.venv/bin/ruff check .
.venv/bin/mypy src tests
.venv/bin/pytest --cov=password_hub
```

Owner-control regression tests (Playwright browser + a synthetic MCP
lifecycle against a live loopback server) live in
`tests/test_website_grants.py` and run as part of the full suite:

```bash
.venv/bin/pytest tests/test_website_grants.py
```

Why the lifecycle looks the way it does: default-off grants deny all four
maintenance tools; the owner grants two permissions in the browser; the granted
`update_entry_metadata` and `request_retirement` calls succeed over real
Streamable HTTP `/mcp` (the deposit path for `create_entry`/`rotate_secret` is
exercised through its write-only `/deposit/<ticket>` endpoint); the owner
revokes `update_entry_metadata` in the browser and the very next MCP call is
denied with nothing changed; the owner approves the retirement in the queue and
the entry is retired; the Activity page shows the redacted trail with no secret
value or raw token anywhere in the page or URL.
