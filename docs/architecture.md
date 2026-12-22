# Architecture and observed compatibility

This document describes how Giljo Agent Password HUB is built and what has
actually been observed working. It is written for the owner evaluating the hub
and for contributors. Compatibility claims are limited to what was exercised;
anything not run is marked NOT RUN rather than assumed.

The hub is a self-hosted, single-owner credential service for private LANs: one
Linux container holding one encrypted database, serving the owner's website and
API plus one MCP endpoint for agent harnesses. It is not a commercial product,
not a SaaS, and never exposed to the public internet.

## The big picture

One FastAPI application serves four surfaces from one process:

| Surface | Path | Who uses it |
|---|---|---|
| Owner website | `/`, `/entries`, `/tokens`, `/settings`, `/import`, `/help`, ... | The owner, in a browser over verified HTTPS |
| Owner HTTP API | `/api/v1/...` | The owner and the bootstrap CLI |
| MCP endpoint | `/mcp` | Agent harnesses, one bearer token per harness |
| One-time fetch and deposit | `/t/{token}`, `/deposit/{ticket}` | Short-lived, single-use redemptions |

`password_hub.app.create_full_app()` wires all of them: the owner API and
website mount inside `create_app()`, the fetch and deposit routers are added as
extra routers, and the MCP server mounts at `/mcp` with its own session
lifespan. `create_app()` alone builds the owner-only app without MCP, fetch or
deposit routes.

Everything runs inside one container. The image (`Dockerfile`) runs as
non-root uid/gid 10001; the compose files (`docker-compose.yml`,
`compose.test.yml`) add a read-only root filesystem, dropped capabilities and
`no-new-privileges` for the container.
The container keeps state in two named volumes: `gph-data` at `/data` (the
encrypted database, its keyring and the generated TLS material) and
`gph-keyfile` at `/keyfile` (the opt-in startup key file). At `/backup` it has the backup
folder that the owner chose, or else the empty volume `gph-backup`, which the hub does
not use. Only port
8443 (HTTPS) is exposed.

## Components

### Core vault (`vault.py`, `db.py`, `entries.py`, `tokens.py`, `keyring.py`, `crypto.py`, `backup.py`)

The core library owns the encrypted SQLCipher database, typed entries with
secret and plain fields, last-10 version history per field, metadata-only
search, agent tokens, the activity log, the import engine and encrypted
backup/restore. A `Vault` starts locked; every data call on a locked vault
raises `HUB_LOCKED`. The database key is wrapped twice, by the owner password
(Argon2id) and by the recovery key (HKDF-SHA256), with both envelopes stored in
a separate keyring file (mode 0600) so unlock can unwrap the key before the
database opens. Migrations are versioned SQL files applied transactionally.

At process start the hub makes one attempt to open the vault with the key file at
`GPH_KEY_FILE_PATH` (`HubState.open_at_startup`). There is no timer and no second
attempt after **Lock**. The setting that allows this is stored inside the
encrypted database, so the hub can read it only after the key fits. If the setting
is off, the hub closes the database again and stays locked. Any pending migration
has then already run. Every failure leaves the hub running with a locked vault.
With `GPH_INSECURE_MCP` on, the hub makes no attempt. Opening a locked vault, by
key file or password, deletes all stored owner sessions in the same transaction as
the activity record. If that fails, the vault stays locked.

A restore record that cannot be repaired does not stop the process, and neither does
key data without its database. `Vault` starts locked, and `Vault.check_files` refuses
every attempt to open, create or recover until the files are in order.
`Vault.blocked_by` gives the reason, and `Vault.first_run` is false, so first-run setup
is not offered. `Database.use` turns a busy database into
`DB_BUSY`, a disk that is full or fails into `DISK_FULL` or `DISK_ERROR`, and a connection
that Lock closed into `HUB_LOCKED`; other database errors stay internal errors. After `call_api` or `ssh_run` sent something, a failed record
becomes `ACTION_NOT_RECORDED` (`RemoteAction`), so nobody is told to try again. A
one-time link and its activity record are written in one transaction, and so is every
other change with its record (`Vault.change`).

On a full disk a signed-in owner can still read every page and press **Lock**. Pages that
only read write nothing but the time of the last visit, and if that fails, the
`SessionService` still has it in memory. Sign-out works too: a session that memory does not
know is over, also if its row is still there. Each signed-in page then shows a warning until a change
is saved again. Sign-in must write, so it is refused with the reason.

### Files of a stopped restore (`backup.py`)

A restore that is killed leaves files named `.restore-*` beside the vault. At the next
process start (`HubState.open_at_startup`), `delete_old_restore_files` deletes them:

- `.restore-XXXXXXXX.json`, `.restore-XXXXXXXX.db` (also with `-journal`, `-wal` or `-shm`)
  and `.restore-backup-XXXXXXXX.bak`, with exactly eight characters from `a-z`, `0-9` and `_`.
- Only normal files, only in the folder of the vault, and only if the database and its key
  data are both there.
- Never while any `*.restore.json` record is in that folder, also not one of another vault.
- Never while a restore runs. A restore holds a shared lock (`flock`) on the folder itself,
  from before its first file until it ends. The cleanup needs the exclusive lock and does not
  wait for it. The lock also works between processes and containers on one host, and ends
  with the process. On a file system without such locks, nothing is deleted.

### Log of unexpected errors (`errors.py`)

The text of an error can quote a value. `type_and_place` gives what the log may say, such as
`RuntimeError at vault.py:812`. The app uses it for its own log lines. At start it also adds a
filter to all log handlers of the process, because the MCP library, uvicorn and asyncio log
an unexpected error with its full text.

### Threads, waiting and locks (`workers.py`, `db.py`, `vault.py`)

Nothing that can wait runs on the event loop: no database, file, password hash or lock.
Such work runs in worker threads, in separate groups of places:

| Places | Used by |
|---|---|
| `LOCK`, 2 | Only **Lock** |
| `ENTRANCE`, 12 | The sign-in and recovery pages and routes, and the static files they need |
| `AGENTS`, 20 | MCP token checks and tools |
| `LINKS`, 8 | One-time links and deposits, which need no token |
| Default, 40 | Everything else: website, owner API, restore, import |

If a group is full, the next call waits for a free place. Async code with several steps
(`call_api`, `ssh_run`, restore) uses a thread for each step. The steps of `call_api` and
`ssh_run` also finish if the caller gives up, so an action that ran keeps its record.

A vault has one database connection, and one caller uses it at a time. If another process
holds the database, a call waits about 5 seconds and then answers `DB_BUSY`. It waits in
short steps. Between the tries to start a change, other callers can use the connection to
read. **Lock** ends every wait at once, and these calls answer `HUB_LOCKED`. A change that
already began may finish first. Lock and the sign-in page check the session in memory
(`SessionService.recall`), so they need no database at all.

Nobody who is not signed in can make a website or owner API route wait for the database or
take an upload: an unknown session is refused from memory, and so is a sign-in above the
limit.

A request can wait between the check of its owner and its work. `SessionService.bind`
therefore ties the request, with all its threads, to the session, the `Vault` and its session
epoch. `Vault._require_unlocked`, which every step needs, refuses it with `HUB_LOCKED` after
Lock, recovery, restore or sign-out, also if the owner signed in again meanwhile. Only the
record of an action that already ran is saved in that case (`for_any_session`). For agents,
the step that loads a secret checks the token again. `call_api` and `ssh_run` check it once
more right before they send something. What is on its way then, a revoke cannot stop.

Locks are always taken in this order, from top to bottom:

1. `owner_api._RESTORE_REQUEST`: one restore request at a time. A restore retires the old
   `Vault` object, so no sign-in can open files that are being replaced, and puts a new one in
   its place at every end.
2. `backup._RESTORE_LOCK`: whoever replaces vault files (restore, setup, recovery, password
   change). Or `vault._KEY_FILE_LOCK`: whoever changes a key file. Nobody holds both.
3. The state lock of the `Vault`: opening, locking and replacing keys. No password hash and
   no key-file work runs under it, and no change in the database of an open vault.
4. The lock of its `Database`.

A key-file folder can hang. Then only the one change that uses it hangs. A second change
gives up after 5 seconds, and opening the vault waits half a second for the cleanup of that
folder. Settings waits as long to compare two paths. If **Lock**, a recovery or a restore comes during a change, the hub can save nothing
more for that change. It removes the new key file again, as after any other failure. Settings
can then name a path without a file until the next save.

### Automatic backup (`backup_job.py`)

If `GPH_BACKUP_DIR` is set, the app starts one daemon thread (`BackupJob`) and stops it at
shutdown. Compose mounts the folder from `GPH_BACKUP_HOST_DIR` at `/backup` and passes the
setting on. The entrypoint sets `GPH_BACKUP_DIR=/backup` only if it is not empty. The thread looks at the clock once a minute. `Vault.wake_backups`
wakes it after every open and password change.

- A backup is due if the last good one is older than the latest 02:00 UTC, or if the key
  envelopes changed since then, or if one began and was not good. After a failure the next try is one hour later, or at the
  next wake-up.
- The steps are: write to the vault first, check the folder and its marker file, make the
  backup, write a temporary file, sync, read back, decrypt, compare, rename, record, delete
  old files. `backup.py` supplies the format and the check with the key of the vault.
- The thread holds no lock of the vault while it uses the folder, so a share that hangs
  does not hold up sign-in, **Lock** or agents. Pages read the saved state and never touch
  the folder. A separate lock allows one backup at a time.
- The state is one JSON row in `meta` (`automatic_backup`): the hub id, the folder id, the
  time of the last good backup, a hash of its key envelopes, if a backup is unfinished and
  the last reason for a failure. A restore replaces it: the
  restored vault gets a new id and writes nothing before the owner confirms the folder. So a
  copy never deletes the files of the hub that it came from.
- The time in a new name is now, or one second after the latest name of this hub that is not
  more than a minute ahead. So the newest name has the newest password, also after a small
  correction of the clock, and one wrong clock does not move all later names.
- For each of the newest 14 UTC dates with a backup, the newest file stays. The new file
  always stays. Only normal files whose name matches this hub's id exactly are deleted.
- The folder check uses the mount table, so it also finds an overlap with the vault data
  behind two different mounts.

### Owner HTTP API (`owner_api.py`, `api_schemas.py`)

The versioned `/api/v1` surface: bootstrap, unlock and lock, session
management, entry CRUD with optimistic revision checks, secret reveal with
fresh authentication, SSH key generate/import, host-key status and acceptance,
per-entry API and SSH settings, owner-invoked `api-call` and `ssh-run`, token
and grant management, import propose/confirm, backup download and restore, and
maintenance prompt listings. See [docs/api-contract.md](api-contract.md) for
the endpoint contract.

### MCP server (`mcp_server.py`)

Streamable HTTP at `/mcp` only (no stdio, no legacy SSE transport), built on
the official MCP Python SDK (pinned `mcp==2.3.0`). Ten tools in two groups:
six discovery-and-use tools — `search`, `get_entry`, `use_secret`,
`run_with_secret`, `call_api`, `ssh_run` — available to any token with access to an entry, and
four separately granted maintenance tools — `create_entry`,
`update_entry_metadata`, `rotate_secret`, `request_retirement` — which are
off by default and require their own per-token owner grant. Every request and
every tool call re-verifies the bearer token, re-applies token entry scope,
entry `allowed_token_ids` and active-state checks, and returns `HUB_LOCKED`
while the vault is locked. No tool returns a secret value; there is no
`get_secret`, export or reveal tool. See [docs/mcp.md](mcp.md) for schemas and
supported protocol versions.

### One-time fetch links (`fetch_links.py`, `fetch_routes.py`)

`use_secret` issues a link bound to one field (`run_with_secret` issues one such
link for each variable), the requesting token and the
MCP request source address. Redemption at `GET /t/{token}` returns the bare
value once as `text/plain` with `Cache-Control: no-store`; reuse, expiry,
wrong source address or a revoked or ended token returns HTTP 410 with no detail and a
value-free activity warning. Link tokens are 256 bits of randomness stored only
hashed, with a default 60-second lifetime the owner can set between 15 and 300
seconds.

### Write-only deposits (`grants.py`, `maintenance.py`, `deposit_routes.py`)

Agent-side entry maintenance is separate from reading. Four per-token grants
(create entry, edit metadata, rotate secret, request retirement) are off by
default and granted individually. When a granted agent changes a secret, the
value never travels through the MCP channel: the tool returns a short-lived,
single-use write-only deposit URL bound to the token, source address, action,
entry and revision, and the hub applies the change atomically with the grant,
token, deposit, entry-state and revision checks re-verified inside one
transaction. Ticket, token and state refusals all return the same 410
`DEPOSIT_GONE` body (input-validation and transport errors answer normally).
Retirement requests stay pending until the owner approves them in the website.

### Operations engines (`api_call.py`, `ssh_ops.py`, `operations.py`)

`call_api` sends HTTP requests to the entry's stored base URL only, never
follows redirects, attaches the stored credential in the entry's configured
mode (bearer, basic, header or query), refuses writes unless the entry allows
them, and redacts every entry secret from the response before returning it.
`ssh_run` connects with key-only AsyncSSH auth against a pinned host key,
refuses a changed host key until the owner accepts the new one, gates `sudo`
per entry, runs `sudo -n COMMAND` with no stdin (the hub stores no sudo password,
so sudo needs a passwordless sudo rule on the server), and redacts secrets from output. Both cap output size and duration and
record metadata-only activity rows. See [docs/operations.md](operations.md).

### Owner website (`website.py`, `templates/`, `static/`)

A server-rendered website for entries, tokens and grants, retirement requests,
activity, import, settings and maintenance prompts, with CSRF protection,
secure cookies (`HttpOnly; Secure; SameSite=Lax`) and a dark Giljo brand UI
using bundled fonts and icons only. The offline Help page at `/help` renders
the packaged Markdown body (`data/help.md`) through a minimal safe renderer:
fragment-only links, escaped source text, copyable blocks only on
prompt-tagged fences, and no external requests. Help renders identically
before setup, while locked, signed out and signed in.

### First-run and maintenance CLIs (`bootstrap.py`, `backup_cli.py`)

`python -m password_hub.bootstrap` is the recommended first-run path: run by
the owner in a private terminal inside the container, it talks only to the
loopback HTTPS bootstrap API with certificate verification, hides the password
while typing, asks the owner to confirm offline storage with `YES` before
anything is written, shows the recovery key exactly once, and finishes only
after the owner has stored it offline and typed `STORED`.
`python -m
password_hub.backup_cli` verifies a saved backup or performs an offline
restore, reading secrets only through hidden prompts on an interactive TTY.

### TLS and packaging (`tls.py`, `packaging/entrypoint.sh`, `Dockerfile`)

On first start with no owner certificate, the hub generates a local CA and a
server certificate under `/data/tls` covering `localhost`, the configured
`GPH_TLS_HOSTNAME` (as a DNS name or IP SAN), `127.0.0.1` and `::1`; other LAN
addresses need an owner-supplied certificate mounted read-only. The entrypoint
validates the environment, fails closed on insecure cookie mode or missing or
mismatched TLS material, only warns about an unsafe key file, and starts uvicorn over HTTPS with access logging
disabled so one-time fetch URLs never land in logs. At a stop, requests get 4 seconds to
end. Then uvicorn cancels them, and `call_api` and `ssh_run` record what they already sent,
before Docker kills the process after 10 seconds. The image bundles the
licence, generated dependency notices (`/app/NOTICES.txt`) and checksums
(`/app/SHA256SUMS`).

## Trust boundaries

Three zones, in decreasing order of trust:

1. **The hub host.** Runs the container and holds the encrypted database, the
   keyring and the TLS material. Whoever controls this host controls the
   vault; the hub's controls assume the host itself is not compromised.
2. **The owner's browser and terminal.** The owner authenticates to the
   website, runs the private-TTY bootstrap and enters every secret value.
   The design keeps the agent out of these moments: bootstrap and restore CLIs
   read secrets only from hidden TTY input, and the website reveal requires
   fresh authentication.
3. **Agent workstations.** Agents hold one bearer token each and reach the hub
   only through MCP. They see metadata and permitted operations, never stored
   values; secret material crosses only through one-time fetch links the
   workstation redeems, or through hub-side operations whose output is
   redacted.

The stated limit applies across all three: the hub prevents **accidental
disclosure** in chats, transcripts and logs. It does not protect against a
malicious agent with shell access on a workstation, a compromised endpoint, or
anyone who obtains an unlock credential. Possessing the encrypted data volume
alone does not open it. Together with the owner password, the recovery key or the
key file, it does.
See [SECURITY.md](../SECURITY.md) for the full model and limits.

## Network behavior

The hub makes zero hub-initiated outbound connections at startup, while idle,
on edits, on searches and on fetch redemption. Outbound traffic happens only
on an explicit owner or agent `call_api`, `ssh_run` or Test-connection action
to a stored host. The automatic backup writes to a mounted folder. If that folder is a
network share, the host makes the connection, not the hub. The website loads no hosted scripts, fonts or analytics, and
the offline Help page makes no non-same-origin requests. The acceptance smoke
script patches `socket.socket.connect` and asserts an empty outbound record
across those flows (`startup_no_outbound`, `idle_edit_search_fetch_no_outbound`,
`total_no_outbound`).

## Observed compatibility

Container checks below were observed on Linux x86_64 and Windows Docker Desktop
with synthetic data only. Native client checks also cover Windows as listed below.
Initial container observation: 2026-12-16
(repository gates re-runnable from a checkout; `scripts/acceptance_smoke.py`
prints each named check) with the offline Help and browser checks observed
2026-12-18 on the same host.

### What was exercised and passed

| Area | Observed result |
|---|---|
| Repository gates | `ruff check .` and strict `mypy src tests` must pass with zero errors; full pytest suite must pass with coverage above the 80% floor (see [CONTRIBUTING.md](../CONTRIBUTING.md)) |
| Container | `docker build` and `docker run` on Linux Docker 29.10.2: a new container starts locked, `GET /healthz` returns `{"status":"ok","locked":true}` over verified TLS; secure cookies observed on unlock; `/app` licence, notices and checksums verified |
| Compose | `docker compose config` validates both compose files; the test install binds an available loopback port |
| Acceptance smoke | `scripts/acceptance_smoke.py` passed all 47 named checks on Linux x86_64 (2026-12-19). The synthetic checks cover canary non-disclosure, no hub-initiated outbound traffic in the observed flows, loopback bootstrap, one-time address-bound fetch, revocation, restart with an unsafe key file (stays locked) and with a valid one (agent search works, the website still asks for the password), recovery and backup/restore. Replacing an existing vault requires explicit confirmation; a rejected restore preserves the existing data. |
| Offline Help | `/help` serves the packaged Markdown before bootstrap, while locked, signed out and signed in, with zero non-same-origin requests; copy buttons write the exact catalog text in headless Chromium |
| MCP endpoint | Bearer auth, token scoping and revocation, `HUB_LOCKED` errors and the five tools covered by the pytest suite over real Streamable HTTP |

### Client and station checks

| Harness | Config entry documented | Real client launched | Station OS exercised | Result |
|---|---|---|---|---|
| Hermes | Yes | No | None | NOT RUN |
| Claude Code 2.1.319 / 2.1.351 | Yes | Yes | Linux / Windows 11 | Authenticated HTTPS search passed after two cold launches per OS |
| Codex 0.179.0 / 0.178.0 | Yes | Yes | Linux / Windows 11 | Authenticated HTTPS search passed after two cold launches per OS |
| OpenCode 2.6.4 | Yes | Yes | Ubuntu 24.04 and 26.04.1 LTS x86_64 | Native remote MCP search passed, including two interactive launches on 24.04 |
| Antigravity | Yes | No | None | NOT RUN |
| Gemini CLI | Yes | No | None | NOT RUN |
| Cursor | Yes | No | None | NOT RUN |
| Windsurf | Yes | No | None | NOT RUN |
| VS Code/Copilot | Yes | No | None | NOT RUN |
| Cline | Yes | No | None | NOT RUN |
| Roo Code | Yes | No | None | NOT RUN |
| Generic MCP | Yes | Python MCP client | Linux | Streamable HTTP integration suite |

The 2026-12-18 Claude Code/Codex tests used the real client binaries, a local
deterministic model fixture and a synthetic HTTPS hub. They verified native tool
discovery and authenticated search with client-scoped CA trust and isolated
profiles. They did not test model reasoning or OS secret-manager persistence.
Codex's synthetic search tool was explicitly approved in its isolated profile.

Windows clients ran natively, reaching the fixture through loopback-only SSH
forwarding. Test profiles were removed.

On 2026-12-19, Windows 11 with newly installed Docker Desktop 4.103.0 (Engine
29.10.2, WSL 2 backend) loaded the exact Linux-tested `1.0.0rc1` image archive.
The shipped Compose file started it on loopback with persisted settings.
Verified HTTPS health and offline Help passed from Windows Python, all 39
synthetic acceptance checks passed inside that image, and container recreation
preserved the volumes and CA identity.

After interactive approval of the disposable CA in the Windows current-user
root store, Edge 159.0.4402.55 loaded `/help` in a fresh headless profile using
default certificate trust. **Default Windows curl failed** with
`CRYPT_E_NO_REVOCATION_CHECK`: trusting the CA did not provide the revocation
information required by Schannel. The station helper's `check-curl` correctly
stopped setup. No certificate-validation or revocation bypass was used.
This remains a Windows agent-installation blocker, despite the successful
container, browser and client checks.

Ubuntu under WSL 2 reached that Docker Desktop hub using curl with an explicit
CA file. A separate native Docker Engine installation inside WSL remains
**NOT RUN**. The end-to-end Windows owner bootstrap and client-pairing workflow
was not exercised against the Docker Desktop installation.
Native macOS and ARM64 execution remain **NOT RUN**. Prompt and browser tests cover
all 11 named harnesses plus Generic MCP; this is not a claim that all clients ran.

On 2026-12-18, a disposable OpenCode server loaded the project template
with a synthetic token supplied by environment variable and the verified
CA supplied via `NODE_EXTRA_CA_CERTS`. Its local API reported a connected
server and returned the expected metadata through the native MCP client.
The test used the experimental MCP Apps API to invoke `search` without an
interactive session. Normal setup does not require that API.

A separate Ubuntu 24.04 VM started without Docker or OpenCode. The test
installed Docker 29.1.3 and Compose 2.40.3, loaded the verified local image,
bootstrapped a synthetic vault and ran the pairing helper through a private
TTY. OpenCode 2.6.4 used the normal shared service, a persistent CA path and
a per-user file reference. A deterministic local model drove `opencode run`
through Code Mode after two service restarts. Both searches returned empty
results from the new vault. Two ordinary interactive `opencode` launches
without flags also returned authenticated empty results with the local model.
A deliberately invalid bearer failed the check.
No experimental API, temporary token export or test entry was needed.

On that VM, the Ubuntu CA store was sufficient for curl. Headless Chromium
161 still rejected the certificate. The station helper imported the verified
CA into the active user NSS database at `~/.local/share/pki/nssdb`. Running
the helper twice preserved the same certificate. A fresh Chromium process
then loaded `/help` with HTTPS verification enabled (HTTP 200).

A separate Linux test of the updated pairing helper confirmed that the
shared OpenCode 2.6.4 process ID changed. The agent checked the named MCP
connection and performed a native empty-vault search after merging the
entry and again after a stop/start. In the same test, `check-curl` rejected
the untrusted hub despite a successful pinned Python check. With the CA
added to an isolated copy of the default Linux trust bundle, both
`check-curl` and plain `curl -fsS` reached `/healthz` on both passes.
The workstation's trust bundle was unchanged.

With a second synthetic hub configured globally, the test driver called
`search` once on the approved project hub and made zero tool
calls to the global hub. With the project CA omitted, verification stopped
before any tool call. OpenCode still contacted the enabled global server
for discovery. Disabling that server in the disposable profile eliminated
all traffic to it in both cases. These checks exercise the documented
procedure; they cannot prevent an agent from ignoring the instructions.
The test removed its temporary profiles, certificates and vaults. System
trust and existing client configurations were unchanged.

| Station OS / runtime | Packaging or CA steps executed | Result |
|---|---|---|
| Linux (the Docker host above) | Build, start, TLS health, loopback bootstrap, unlock cookies, checksums, compose validation | PASS |
| WSL 2 Ubuntu | Verified HTTPS curl to the Docker Desktop hub with an explicit CA | PASS transport; separate native Docker Engine installation NOT RUN |
| Windows 11 Docker Desktop | Exact candidate load, shipped Compose start/recreation, TLS health, offline Help, 39 acceptance checks | PASS; end-to-end owner setup and client pairing NOT RUN |
| Windows 11 trust | Current-user CA approval and fresh Edge headless process | Browser PASS; default curl FAILED on revocation checking |
| Windows 11 native clients | Claude Code/Codex scoped CA trust and authenticated search | PASS against the separate synthetic fixture |
| macOS (CA trust, harness config) | `security add-trusted-cert` documented | NOT RUN |

The twelve-harness setup catalog (Claude Code, Codex, Antigravity, OpenCode,
Hermes, Gemini CLI, Cursor, Windsurf, VS Code/Copilot, Cline, Roo Code and a
generic MCP client) is fixed text served at `/help` and from the token page;
the table above records each client's evidence. No blanket compatibility claim
is made for any harness or OS: run a
harness on a station before relying on it there.

## Where to read more

- [docs/quickstart.md](quickstart.md) — install, CA trust per OS, tokens and
  MCP configuration, backup and recovery, offline upgrade.
- [docs/owner-walkthrough.md](owner-walkthrough.md) — the owner website,
  page by page.
- [docs/api-contract.md](api-contract.md) — the owner API contract.
- [docs/mcp.md](mcp.md) — MCP tool schemas and protocol versions.
- [docs/operations.md](operations.md) — `call_api` and `ssh_run` limits.
- [SECURITY.md](../SECURITY.md) — the security model and stated limits.

## About the screenshots in this repository

The two screenshots under `docs/assets/` were captured on 2026-12-19 from the
real application running on a Linux x86_64 host: the app was started
in-process on `127.0.0.1` from a checkout of this repository with a throwaway
synthetic vault in a temporary directory, and the pages were rendered by
headless Chromium driven by Playwright. The captured pages are the offline
Help page at the agent-setup-prompts section and the owner sign-in page of a
locked vault. Both pages are code-owned static text, so no entry values,
tokens, passwords, recovery keys, hostnames or deployment data can appear in
them, and the capture script asserted their absence before saving. The
capture script is kept outside the repository and is not shipped; rerun the
same procedure from any checkout to reproduce. The
screenshots show Linux Chromium only; no other browser or OS was captured.
