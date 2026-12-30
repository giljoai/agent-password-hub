# Security policy

Giljo Agent Password HUB is a self-hosted, single-owner credential service for
private LANs. It is a free community utility under the MIT license. This page states what
the hub protects, what it does not, and how to report a problem.

## The security model

**One encrypted database.** All entries live in one SQLCipher database opened
with a random 256-bit key. The key is wrapped twice, once by the owner password
(Argon2id) and once by the recovery key (HKDF-SHA256), and the two envelopes
live in a separate keyring file next to the database (mode 0600). Cryptography
comes from maintained libraries (Argon2id via `argon2-cffi`, authenticated
encryption via `cryptography`); the hub implements no cipher of its own.

**Locked by default.** Unless the owner turns on automatic opening, every
start leaves the vault locked. Agent tool calls receive a `HUB_LOCKED` error
until the owner signs in with the owner password.

**Automatic opening is opt-in and signs nobody in.** The owner can turn on a key
file in Settings. The hub then tries once, at process start, to open the vault
with the file at `GPH_KEY_FILE_PATH`, so agents with a valid token can work after
a restart. No website or API route accepts the key file. Owner access always
needs the owner password; the recovery key can set a new one. Opening a locked
vault, by key file or password, ends every owner session, so each restart needs a
new sign-in. Agent tokens keep working.

If the key file is missing, does not fit the vault, is a link, belongs to another
user or has a mode other than 0600, the hub runs with a locked vault. The hub log
and the Settings page give the reason without secret values. The hub never opens
the vault by itself while `GPH_INSECURE_MCP` is on.

The on/off setting is stored inside the encrypted vault. If the file at the
startup path fits the vault, the hub opens the database briefly to read that
setting, also when it is off, and then closes it again. A pending schema
migration can run in this step, before the owner signs in. Make and verify a
backup before you start a newer version.

The vault names each key-file path before a key file is written there, and until the
file is gone. If the process stops in between, Settings shows every path where a key
file can still be, and the next save finishes the change. A hard stop during the write can
also leave a temporary copy of the key in the key-file folder. Its name starts with
`.tmp-`. The hub removes it when the vault opens again or when you save the startup
settings. The hub writes a key file
only to a free path or over an empty file or an old key file. It refuses links,
folders, pipes, sockets and devices.

**Recovery always shows the new recovery key.** Saving the new keys is the last step
that can fail. After it, the hub locks the vault and shows the new key, also when the
activity record cannot be written. The hub log then says that the record is missing.
Before it, a failure changes nothing and the old recovery key still works.

**Changes and their records belong together.** The hub saves a change to an entry,
token or permission in one transaction with its activity record. If the hub answers
"try again", that change was not saved. Two changes live outside the database: a new password
and new recovery keys. If only their record fails, the change counts and the hub log
says that the record is missing.

**Agents get metadata and permitted operations.** The MCP server
exposes ten tools in two groups. Six discovery-and-use tools — `search`,
`get_entry`, `use_secret`, `run_with_secret`, `call_api`, `ssh_run` — are available to any token
with access to an entry. Four maintenance tools — `create_entry`,
`update_entry_metadata`, `rotate_secret`, `request_retirement` — require their
own per-token owner grants and are off by default. Search and entry detail
return names, aliases, descriptions, usage
notes and field labels only. There is no `get_secret`, export or reveal tool,
and no tool result contains a secret value. A one-time link from `use_secret` or `run_with_secret` is
different: whoever opens it gets the real value (see below). `call_api` and `ssh_run` attach the stored
credential hub-side. Both also replace entry secrets in anything they return. That
replacement is a safety net for accidents: it finds the exact value, not an encoded or
changed copy.

**Ask me first.** An agent can be tricked by a web page or a file into using a
credential in a harmful way. For an entry with this switch on, the hub does nothing
for `call_api`, `ssh_run` or `use_secret` until the owner allows that exact call on
the website, one time: the tool, the entry, the token and its arguments. An approval
for one command does not allow another one. The switch is off by default, so it
protects only the entries where the owner turned it on. It is as strong as the
owner's reading of each request: the owner sees the command, or the request line and the
start of a request body (the first 1500 characters). Known secret values of the entry are
replaced in that text; a secret of another entry is not recognised. The maintenance tools are not held by this switch.
They have their own permissions.

**Scoped tokens.** Each harness gets its own bearer token, stored only as a
hash. A token's entry scope decides which entries it can reach, each entry's
`allowed_token_ids` narrows that further, and the four entry-maintenance
permissions (create entry, edit metadata, rotate secret, request retirement)
are off by default and granted per token. Revoking a token rejects it on the
next request. The owner can also let a token end by itself after 30 or 90 days; the
default is never. From that moment the hub refuses the token everywhere, with its
links, deposits and retirement requests. Only an API call or SSH command that already
started may finish. The owner can extend an ended token without a new value, but a
revoked token never comes back. The end depends on the clock of the machine that runs
the hub: if that clock is set back, an ended token works again until the same moment. The website shows every token's effective access as the hub
resolves it.

**One-time fetch links.** `use_secret` returns a command containing a
short-lived link. `run_with_secret` returns one line with such a link for each
variable. That line puts the values in the environment of the agent's own command
and does not run the command if a link fails. The values stay out of the chat, but
the program that runs, and the machine it runs on, do get them. The link is single-use, defaults to 60 seconds (owner
configurable 15 to 300), is bound to the field, the requesting token and the
MCP request source address, and returns the bare value once as `text/plain`
with `Cache-Control: no-store`. Reuse, expiry, a wrong source address or a
revoked or ended token all return HTTP 410 with no detail, and each refusal is recorded
in the activity log without the value.

**Write-only deposits for secret changes.** When a granted agent creates an
entry or rotates a secret, the value never travels through the MCP channel
(tool arguments are recorded in harness transcripts). The tool returns a
short-lived, single-use HTTPS deposit URL bound to the token, source address,
action, entry and revision; the deposit ticket is 256 bits of randomness stored
only as a hash, and ticket, token and state refusals all return the same 410
`DEPOSIT_GONE` body so an attacker cannot tell them apart (input-validation
and transport errors answer normally).

**Pinned SSH and pinned API hosts.** SSH access is key-only with hub-side
Ed25519 generation; host keys are pinned, and a changed host key fails closed
until the owner accepts the new key. `sudo` is off per entry. The hub stores no
sudo password and sends none: it runs `sudo -n` with no stdin, so sudo works only
with a passwordless sudo rule that you set on the server. `call_api`
contacts only the scheme and host of the entry's stored base URL, never follows
redirects, refuses writes unless the entry allows them, and caps response size
and duration.

**Verified TLS for the hub by default.** The hub's own website, API and MCP
endpoint serve HTTPS with an owner-supplied
certificate or a locally generated certificate authority that each workstation
trusts once. Session cookies are `HttpOnly; Secure; SameSite=Lax`, and the
container refuses insecure cookie configuration. Fetch and bootstrap commands
in the documentation always verify certificates; templates never use an
insecure flag. Outbound calls are separate: `call_api` honors the scheme
stored on each entry (plain HTTP is supported for local fixtures; use
verified HTTPS for real credentials), and `ssh_run` authenticates with its
pinned host key rather than TLS.

**Quiet by default.** The hub makes zero hub-initiated outbound connections at
startup, while idle, on edits, on searches and on fetch redemption. Outbound
traffic happens only on an explicit owner or agent `call_api`, `ssh_run` or
Test-connection action to a stored host. The website loads no hosted scripts,
fonts or analytics, and container access logging is disabled so one-time fetch
URLs never land in logs.

**Owner-only flows stay owner-only.** First-run bootstrap is loopback-only and
the recommended path is a private-TTY CLI that shows the recovery key exactly
once. Import previews values redacted (length plus at most two characters at
each end) and writes nothing until the owner confirms. Backups are one
encrypted file with no plaintext secrets, no TLS material and no key file;
restore stages and verifies before swapping. A wrong key or corrupt file leaves
existing data untouched. A restore journal lets startup recover a complete
database/keyring pair after process interruption, including interruption during
rollback. The vault remains locked. If the journal or a recovery file is damaged,
the hub runs with a locked vault. It refuses to open, create, recover or restore a
vault at that path, and it keeps every file. The log, the sign-in page and the API
say that a restore did not finish. Setup also never overwrites the key data of an
earlier vault whose database is missing. Restore requires exclusive access to the
vault files; stop the service before an offline restore. These process-crash
checks are not a physical power-loss test.

**Automatic backups hold no key.** If the owner mounts a backup folder, the hub saves the
same encrypted file there each night. It never writes the key file, the recovery key or a
password to that folder. It refuses a folder that is, contains or lies inside the folder
of the vault data or of the key file, also behind a link or a second mount, and it refuses
a key-file path in the backup folder. Files get mode 0600 where the file system allows it;
if not, Settings says so. A marker file with a random id stops the hub from writing to a
wrong folder when a network share is disconnected. The id is not a secret. The marker does
not protect against somebody who can change the folder.

**Container hardening.** The image runs as non-root uid/gid 10001. The shipped
Compose files set a read-only root filesystem, drop all Linux capabilities and
enable `no-new-privileges`. The default HTTPS entrypoint rejects insecure cookie
configuration or missing or mismatched TLS material.

## Stated limits

These limits are part of the design, not gaps to be fixed in a later version.

- The hub prevents **accidental disclosure** of credentials in chats,
  transcripts and logs. It does **not** protect against a malicious agent with
  shell access on a workstation or a compromised endpoint. Possessing the
  encrypted data volume alone does not open the vault. Together with the owner
  password, the recovery key or the key file, it does. An agent that can run
  arbitrary commands on the hub host or a workstation can bypass controls
  that rely on that host.
- A one-time fetch link is itself a short-lived credential. Expiry does not
  recall a value already fetched, and the workstation process that redeems the
  link receives the real secret.
- `ssh_run` does not limit commands. An agent can run everything that the stored login
  allows, by mistake or because a web page or file tricked it. Use a login with few
  rights, and limit it on the server.
- With **Allow sudo** the agent has every admin right that the server's passwordless
  sudo rule gives. A rule for all commands gives the agent full control of that server.
  Keep the rule narrow, for one command if you can. The hub stores no sudo password.
- One-time links are on by default for API keys, databases, file credentials and
  "other" entries. Turn them off per entry if the hub can do the work.
- If the owner password and the recovery key are both lost, the data cannot be
  recovered. There is no escrow, no reset channel and no vendor recovery.
- Anyone who gets both the key file and the vault data can open the vault
  without the owner password. Keep the key file away from the vault data and the
  backups. A new owner password or recovery key does not change the database key,
  so an old copy of the key file still fits. Turning automatic opening off
  deletes the key file at the saved path, not copies that you made.
- A backup opens with the owner password or recovery key that was valid when it was made.
  A new password or recovery key does not change the database key. Somebody who has an old
  password or recovery key and one backup file from that time can get the database key from
  it, and that key opens every newer backup too. Deleting the old files helps only if
  nobody copied one. If somebody else may have both, change the stored credentials
  themselves at their services.
- The hub does not read old backup files again. Test a restore from time to time, in a
  separate hub without a backup folder.
- While the key file is on, a restart opens the vault for agents again, even
  after the owner used **Lock**. To keep the vault closed after a restart, turn
  automatic opening off and save first.
- Plain fields and descriptions are readable by every agent token that has
  access to the entry. Move anything sensitive into a secret field.
- `GPH_INSECURE_MCP` is a developer-only mode that removes MCP bearer
  authentication. In the packaged container it also starts plain HTTP and
  disables secure cookies, so fetches and deposits can travel unencrypted.
  Keep it off; both Compose files default to off. It does not unlock the vault
  or change its encryption. The separate developer-only
  `GPH_INSECURE_DEPOSIT` override must also stay off outside isolated
  development.
- The hub is designed for one owner on a private LAN. It has no multi-user,
  multi-tenant or public-internet posture, and exposing it beyond the LAN
  invalidates the model above.

## Reporting a vulnerability

This community project has no bug bounty or paid support commitment.

- Report suspected vulnerabilities **privately** to the maintainer (GiljoAI),
  for example through the repository host's private vulnerability reporting or
  a direct message to the owner. Do not open a public issue with exploit
  details.
- Include the package version and commit, the affected surface (MCP endpoint,
  owner website, owner API, fetch links, deposits, container packaging) and
  reproduction steps.
- Use **synthetic values only** in any report, screenshot or log attachment.
  Never include a real credential, token, password, recovery key or entry
  value; reports containing real secrets will be deleted unread.
- Please keep the stated limits above in mind when reporting: a malicious
  agent with shell access reading workstation memory is outside the design's
  scope, though hardening ideas are still welcome.

## Supported versions

The current `1.0.0rc7` candidate receives fixes; `1.0.0rc6`, `1.0.0rc5`, `1.0.0rc4`, `1.0.0rc3`, `1.0.0rc2`, `1.0.0rc1` and `0.2.0a1` are superseded.
There is no separately maintained long-term-support branch. Because the hub is
deployed offline by design, apply a fix by rebuilding the image from the fixed
source and replacing the container, then verify the startup health check over
verified TLS. See [docs/quickstart.md](docs/quickstart.md) section 8 for the
offline upgrade and rollback procedure.

## Related documents

- [INSTALL_WITH_AI.md](INSTALL_WITH_AI.md) — agent-assisted install with owner
  gates and the private-TTY bootstrap procedure.
- [docs/quickstart.md](docs/quickstart.md) — full install, CA trust per OS,
  locked start and automatic opening, backup and recovery.
- [docs/architecture.md](docs/architecture.md) — components, trust boundaries
  and observed compatibility, including the zero-outbound and canary checks.
- `scripts/acceptance_smoke.py` — the synthetic canary and zero-outbound
  acceptance checks, re-runnable from a checkout.
