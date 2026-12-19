# Security policy

GiljoAI Agent Password Hub is a self-hosted, single-owner credential service for
private LANs. It is a free community utility under the MIT license. This page states what
the hub protects, what it does not, and how to report a problem.

## The security model

**One encrypted database.** All entries live in one SQLCipher database opened
with a random 256-bit key. The key is wrapped twice, once by the owner password
(Argon2id) and once by the recovery key (HKDF-SHA256), and the two envelopes
live in a separate keyring file next to the database (mode 0600). Cryptography
comes from maintained libraries (Argon2id via `argon2-cffi`, authenticated
encryption via `cryptography`); the hub implements no cipher of its own.

**Locked by default.** Every start, restart and container start begins locked.
Agent tool calls receive a `HUB_LOCKED` error and the website requires sign-in
until the owner unlocks the vault. Unlocking with the opt-in key file is an
explicit action, never automatic; a key file with the wrong permissions fails
closed (`INSECURE_KEY_FILE`).

**Agents get metadata and permitted operations, never values.** The MCP server
exposes nine tools in two groups. Five discovery-and-use tools — `search`,
`get_entry`, `use_secret`, `call_api`, `ssh_run` — are available to any token
with access to an entry. Four maintenance tools — `create_entry`,
`update_entry_metadata`, `rotate_secret`, `request_retirement` — require their
own per-token owner grants and are off by default. Search and entry detail
return names, aliases, descriptions, usage
notes and field labels only. There is no `get_secret`, export or reveal tool,
and no tool returns a secret value. `call_api` and `ssh_run` attach the stored
credential hub-side, so the value never reaches the agent; both redact entry
secrets from anything they return.

**Scoped tokens.** Each harness gets its own bearer token, stored only as a
hash. A token's entry scope decides which entries it can reach, each entry's
`allowed_token_ids` narrows that further, and the four entry-maintenance
permissions (create entry, edit metadata, rotate secret, request retirement)
are off by default and granted per token. Revoking a token rejects it on the
next request. The website shows every token's effective access as the hub
resolves it.

**One-time fetch links.** `use_secret` returns a command containing a
short-lived link. The link is single-use, defaults to 60 seconds (owner
configurable 15 to 300), is bound to the field, the requesting token and the
MCP request source address, and returns the bare value once as `text/plain`
with `Cache-Control: no-store`. Reuse, expiry, a wrong source address or a
revoked token all return HTTP 410 with no detail, and each refusal is recorded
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
until the owner accepts the new key. `sudo` is off per entry and a stored sudo
password travels on the channel stdin, never the command line. `call_api`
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
rollback. The vault remains locked. Restore requires exclusive access to the
vault files; stop the service before an offline restore. These process-crash
checks are not a physical power-loss test.

**Container hardening.** The image runs as non-root uid/gid 10001. The shipped
Compose files set a read-only root filesystem, drop all Linux capabilities and
enable `no-new-privileges`. The default HTTPS entrypoint rejects insecure cookie
configuration or missing or mismatched TLS material.

## Stated limits

These limits are part of the design, not gaps to be fixed in a later version.

- The hub prevents **accidental disclosure** of credentials in chats,
  transcripts and logs. It does **not** protect against a malicious agent with
  shell access on a workstation or a compromised endpoint. Possessing the
  encrypted data volume alone does not unlock the vault; the owner password,
  recovery key or enabled key file can restore access. An agent that can run
  arbitrary commands on the hub host or a workstation can bypass controls
  that rely on that host.
- A one-time fetch link is itself a short-lived credential. Expiry does not
  recall a value already fetched, and the workstation process that redeems the
  link receives the real secret.
- If the owner password and the recovery key are both lost, the data cannot be
  recovered. There is no escrow, no reset channel and no vendor recovery.
- With opt-in key-file sign-in enabled, anyone who can reach the hub can sign
  in without the owner password and access vault secrets. They do not need
  the key file themselves. Use this convenience mode only when everyone with
  network access to the hub is trusted as the owner. Possession of both the key
  file and vault data also allows offline access.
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

The current `1.0.0rc1` candidate receives fixes; `0.2.0a1` is superseded.
There is no separately maintained long-term-support branch. Because the hub is
deployed offline by design, apply a fix by rebuilding the image from the fixed
source and replacing the container, then verify the startup health check over
verified TLS. See [docs/quickstart.md](docs/quickstart.md) section 8 for the
offline upgrade and rollback procedure.

## Related documents

- [INSTALL_WITH_AI.md](INSTALL_WITH_AI.md) — agent-assisted install with owner
  gates and the private-TTY bootstrap procedure.
- [docs/quickstart.md](docs/quickstart.md) — full install, CA trust per OS,
  locked vs key-file start, backup and recovery.
- [docs/architecture.md](docs/architecture.md) — components, trust boundaries
  and observed compatibility, including the zero-outbound and canary checks.
- `scripts/acceptance_smoke.py` — the synthetic canary and zero-outbound
  acceptance checks, re-runnable from a checkout.
