# Changelog

All notable changes to Giljo Agent Password HUB are documented here.
Versions follow the `pyproject.toml` version; the project is a self-hosted,
single-owner credential service for private LANs and publishes nothing
automatically.

## 1.0.0rc7 — community release candidate, 2026-12-29

- **Clearer retirement requests.** The page asks one question with two buttons, **Retire entry**
  and **Keep entry**. If something changed after the tool asked, the page says what and you still
  decide. Before, it said "stale" and the approve button was dead. A request closes on its own
  when you retire the entry yourself.
- **Fixed:** words typed in the Entries search before the page was fully loaded were not used.

## 1.0.0rc6 — community release candidate, 2026-12-29

- **Fixed:** the search on the Entries page looked only at the page on the screen while you typed,
  so with more than 25 entries it said "No matching entries" for an entry on a later page. It now
  looks at all entries.

## 1.0.0rc5 — community release candidate, 2026-12-29

- **One Edit page for each entry.** The **Edit** button opens a page that looks like
  "Add an entry", filled with what is saved: name, description, fields, secrets and who can
  use it. One save changes all of it. A saved secret stays hidden and stays the same if you
  leave it empty. Only the type is fixed.
- A field that you added can get a new name. It keeps its value and its older versions.
- Fixed: a value of more than one line could lose its line ends when another detail was saved.

## 1.0.0rc4 — community release candidate, 2026-12-29

- README and CONTRIBUTING: say plainly that this is a simple LAN tool, that hardening is
  in the hands of the developer who runs it, and that contributions are welcome.
- **Add a secret** button on every entry page. Before, an entry that was saved with no
  secret gave no clear way to put one in.
- The website no longer saves an entry of the type **Other** when step 3 is empty.

## 1.0.0rc3 — community release candidate, 2026-12-22

- **Security:** in earlier versions, a command sent with sudo could read the stored sudo
  password and return it in an encoded form. This needed an entry with **Allow sudo** on
  and a stored sudo password. If you used such an entry, change that sudo password.
- **The hub stores and sends no sudo password.** `ssh_run` with sudo sends `sudo -n` and
  works only with a passwordless sudo rule that you set on the server. The sudo password
  field is gone from SSH entries. An old vault can still hold one: remove it on the
  entry page. The **Sudo / Linux admin** entry type is now for the owner only.
- **Changed behavior:** `ssh_run` gives the command no input (stdin). The owner API is
  version 3.0.0: `PATCH /entries/{id}/ssh-settings` takes `allow_sudo` only.
- **New tool `run_with_secret`:** the agent gives its own command, and the hub returns one
  line that runs it with the secrets in that program's environment only. If a value
  cannot be fetched, the command does not run. `use_secret` stays for a program that
  needs the value as input or as a file.
- **New switch "Ask me first" per entry:** with it on, each agent use (`call_api`,
  `ssh_run`, `use_secret`, `run_with_secret`) waits until you allow that exact use on the
  new **Approvals** page. One approval is for one use. The switch is off by default.
  The database schema is now version 9; make a backup before you update.
- The **Approvals** page shows the start of the data of a `call_api` request, with the
  entry's known secrets replaced.
- Say more clearly what one-time links, SSH access and **Allow sudo** give to an agent.

## 1.0.0rc2 — community release candidate, 2026-12-20

- Keep the check for secret-looking text fast on very long input. Before, a long
  run of repeated words in a plain field could make a save slow.
- Update the CI step that saves the candidate downloads to a current version.

## 1.0.0rc1 — community release candidate, 2026-12-20

- Rename the product to Giljo Agent Password HUB, short name APH. New setups use
  the MCP server name `giljo_aph`, the token variable `GILJO_APH_TOKEN` and the
  CA file `giljo-aph-ca.crt`. Existing hubs must keep their Compose project name
  so they keep their volumes. Existing certificates, tokens and client
  configurations keep working under their old names.
- Show the saved API write, SSH sudo and attach options on the entry page, and
  let the owner clear an attach option.
- Require a clean strict type check; remove the 19-error baseline allowance.
- Prevent partial credential output when API or SSH responses cross the size cap.
- Recover a complete database/keyring pair after an interrupted restore or rollback.
- **Changed behavior if the key file is already on:** the hub now opens the vault
  by itself at each start, so agents can work after a restart. Turn the key file
  off in Settings if you want to keep a locked start. The setting stays off by
  default. Only the file at `GPH_KEY_FILE_PATH` is used at start.
- Remove key-file sign-in. The button on the sign-in page and the API route
  `POST /api/v1/auth/unlock-keyfile` are gone. Owner access always needs the owner
  password. The owner API version is now 2.0.0.
- Sign out every browser when a locked vault opens. Each restart needs a new
  sign-in on the website. Agent tokens keep working.
- Keep the container running, with a locked vault, when the key file is unsafe.
  Before, the container stopped.
- Show the result of the last start in Settings. Refuse a key-file path that cannot
  be written or that holds another file, and say when an old key file cannot be
  deleted.
- Always show the new recovery key once the new keys are saved. Before, a full disk or
  a busy database at that moment could hide it while the old key was already gone.
- Keep the hub running, with a locked vault, when an interrupted restore cannot be
  repaired. Before, the process stopped at every start. The hub refuses every change
  at that path, keeps all files, and says why at sign-in and in the log.
- Record a key-file path before the file is written. If the hub stops during the
  change, Settings shows where a key file can still be.
- Refuse a link, folder, pipe, socket or device as the key-file path. Before, the hub
  replaced links, pipes and sockets without a message.
- Refuse the old password when a recovery or password change replaces it during the
  password check.
- Say "try again" when another process uses the database (`DB_BUSY`, 503), and give
  the normal locked answer to a request that meets **Lock**.
- Tell agents and the owner not to repeat an API call or SSH command that was sent but
  could not be recorded (`ACTION_NOT_RECORDED`). Before, the answer was a plain error.
- Keep a one-time link usable if the hub cannot record its use. Before, the link was
  used up and the value was lost.
- Refuse first-run setup when the key data of an earlier vault is still there without
  its database. Before, setup overwrote these keys. A failed setup now removes its own
  new files.
- Save every change in one transaction with its activity record, so "try again" means
  that nothing was saved. An import is now saved completely or not at all. A password
  change succeeds even if only its record fails.
- Record an API call or SSH command that the agent cancelled.
- Let **Lock** work while another process is writing to the database.
- Keep setup, recovery and password change apart from a restore that runs at the same
  moment.
- Show warnings about missing activity records in the container log. Before, a library
  setting hid them.
- Before you upgrade, make and verify a backup. With a key file in place, a schema
  migration can run at start, before the owner signs in.
- Add an automatic encrypted backup each night. It is off until the deployment sets
  `GPH_BACKUP_HOST_DIR` to a folder. Without it, Docker makes one empty volume,
  `gph-backup`, that the hub does not use. The hub checks each file, keeps the newest
  backup of each of the last 14 backup days, and shows a warning on every page when the
  last good backup is older than 48 hours. **Back up now** in Settings and
  `POST /api/v1/backup/now` save one at once.
- Let an agent token end by itself after 30 or 90 days. The default is Never, and tokens
  from before the upgrade never end. The Agent tokens page shows the end, marks the last
  7 days and lists ended tokens under **Expired**. The owner can extend a token without a
  new value; a revoked token cannot come back. The owner API has `expires_in_days`,
  `expires_at`, `state` and `PATCH /api/v1/tokens/{id}/expiry`.
- Answer **Lock** and show the sign-in page at once while many agent calls wait for a busy
  database. Before, each waiting call stopped the whole hub for up to 5 seconds. Lock now
  ends these waits, and the calls answer `HUB_LOCKED`.
- Keep **Lock**, sign-in and recovery working while the folder of the key file or of an
  import does not answer, and while many requests hang. A second key-file change stops
  after 5 seconds with a message. Turning the key file off never waits for another change.
- Refuse every request that waited while its session ended, also after a new sign-in. Check
  an agent token again in the moment in which its secret is read.
- Accept at most 2 MiB from anybody who is not signed in, so that strangers cannot fill the
  memory. Stop reading at the limit also when the client does not send the size.
- Give the owner a working sign-in after every end of a restore, and refuse a sign-in while
  the files are replaced.
- Keep all pages readable and **Lock** working for a signed-in owner when the disk with the
  vault data is full. Each page shows a warning. Sign-in, changes, agents, setup and restore
  say that the disk is the reason (`DISK_FULL`, 507, or `DISK_ERROR`, 500). Before, the
  answer was a plain error, and a restore called a good backup corrupt.
- Stop within the 10 seconds that Docker gives, also while agents are connected, and record
  an API call or SSH command that still runs at that moment. Before, the record was lost.
- Delete the files that a stopped restore left beside the vault, at the next start.
- Never write the text of an unexpected error in an agent tool, `call_api`, `ssh_run`, the
  MCP library or the web server to the log, only its type and place.
- Record an SSH command that ended with an unexpected error, and log the reason.
- Answer 503, 507 or 423 and not 400 or 404 on every website page that meets a busy, full or
  locked vault.
- Give a new automatic backup a name that sorts after the earlier ones, also for many backups
  in one second. Before, a file with the old password could look like the newest.
- Leave out the `WWW-Authenticate` header when a sent agent token is refused. Codex then shows
  the reason. Before, it told the user to log in.
- Open Settings also when the folder of the key file does not answer.
- Reading the settings no longer saves the default values. The first change saves them.
- Restore backups of schema versions 2 to 5 that contain saved settings. Before, the hub
  refused them with "Backup failed integrity verification".
- Refresh contribution guidance for the free MIT-licensed community project.
- Update AsyncSSH to 2.24.0.
- Make installation guidance independent of any particular repository host.
- Verify wheel contents and installed container files against the release source.
- Verify native Claude Code and Codex authenticated HTTPS searches on Linux and
  Windows, twice from fresh client processes with isolated profiles.

No release tag or publication is implied by this section.

## 0.2.0a1 — development pre-release

The complete implemented product: core vault, owner website and API, MCP
endpoint, container packaging, and the prompt-first agent interface. All dates
below are in December 2026; this development line carries no release
tag. The package version has been
`0.2.0a1` since the first implementation commit; the product specification
preceded it as a draft (0.1, then 0.2) and is not a package release.

### Added

- **Core vault.** Encrypted SQLCipher database with a random 256-bit key
  wrapped twice (owner password via Argon2id, recovery key via HKDF-SHA256);
  typed entries with secret and plain fields; last-10 version history per
  field with restore; metadata-only search; agent tokens stored as hashes;
  metadata-only activity log; import engine with redacted preview and
  confirm-gated apply; encrypted backup and staged, rollback-safe restore.
- **Owner HTTP API** under `/api/v1`: bootstrap, unlock/lock, sessions with
  CSRF, entry CRUD with optimistic revision checks, reveal with fresh
  authentication, SSH key generate/import, host-key status and acceptance,
  per-entry API and SSH settings, token and grant management, import,
  backup download and restore.
- **Owner website**: server-rendered dark Giljo UI with bundled fonts and
  icons (no CDNs), typed entry forms and a credential editor, agent tokens
  with per-token grants and an effective-access preview matrix, retirement
  request queue, filtered activity log, settings, import wizard, and the
  offline Help page.
- **Offline Help** at `/help`: the packaged Markdown body
  (`src/password_hub/data/help.md`) rendered by a minimal safe renderer with
  fragment-only links and copyable blocks only on prompt-tagged fences.
  Identical before setup, while locked, signed out and signed in; zero
  non-same-origin requests.
- **Agent prompt catalogs**: `setup_prompts.py` (a setup prompt and a
  behavior prompt for each of 12 harnesses, including a generic MCP client)
  and `maintenance_prompts.py` (backup, recovery, restart, upgrade, rollback,
  migration). Fixed literal text, never derived from request data.
- **Scoped agent maintenance**: four per-token grants (create entry, edit
  metadata, rotate secret, request retirement), off by default (migration
  004). Secret changes travel through a write-only, single-use deposit
  endpoint bound to token, source address, action and revision, with uniform
  410 refusals (migration 005 tracks deposit invalidations). Retirement
  requests stay pending until the owner approves them.
- **First-run bootstrap CLI** (`python -m password_hub.bootstrap`): private-TTY,
  loopback-only, verified-TLS procedure that hides the password, shows the
  recovery key once, and requires offline-storage confirmation before writing.
- **Backup CLI** (`python -m password_hub.backup_cli`): private-TTY verify and
  offline restore for a saved backup, including `--replace` for replacing an
  existing vault after stopping the service.
- **Single-container packaging**: two-stage `Dockerfile` with non-root UID
  10001 and no runtime build toolchain. The Compose files set a read-only root,
  drop capabilities and enable `no-new-privileges`. `compose.test.yml` is
  an isolated loopback rehearsal with its own image tag, volumes and network.
  The image bundles the licence, dependency notices and in-image checksums.
- **MCP additions**: `call_api` accepts JSON object/array bodies; MCP results
  show secret presence and last-known IP addresses; entries carry an
  informational `ip_address` field.
- **TLS**: generated server certificates can include LAN IP SANs in addition
  to `localhost`, `GPH_TLS_HOSTNAME`, `127.0.0.1` and `::1`.
- **Developer mode**: `GPH_INSECURE_MCP` enables a plain-HTTP MCP endpoint
  without bearer authentication for isolated development loopbacks only. Off
  by default in both compose files; see [SECURITY.md](SECURITY.md).

### Security

- SSH host-key pinning hardened against Test-connection/`ssh_run` races.
- The website JavaScript uses the configured CSRF cookie name.
- Container access logging is disabled so one-time fetch URLs never land in
  logs; the entrypoint fails closed on insecure cookie mode or invalid TLS
  material.
- The product specification (0.1 draft, revised to 0.2 draft) and the MIT
  license predate the implementation.
