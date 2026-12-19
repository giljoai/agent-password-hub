# Changelog

All notable changes to GiljoAI Agent Password Hub are documented here.
Versions follow the `pyproject.toml` version; the project is a self-hosted,
single-owner credential service for private LANs and publishes nothing
automatically.

## 1.0.0rc1 — unreleased community release candidate

- Require a clean strict type check; remove the 19-error baseline allowance.
- Prevent partial credential output when API or SSH responses cross the size cap.
- Recover a complete database/keyring pair after an interrupted restore or rollback.
- Clarify the network-trust trade-off of optional key-file sign-in.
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
