# Giljo Agent Password HUB

Giljo Agent Password HUB (APH) is a credential hub for AI agents on your
private network. It is not a personal password manager: it has no browser
autofill, phone app or sharing. Agents find entries by name and use permitted
operations without anyone pasting a password, key or token into chat.

APH is self-hosted and has a single owner. One Linux container holds one
encrypted database, and each agent harness connects through one MCP
configuration entry. The website is for the owner: sign in, add entries, set
permissions and copy agent setup instructions.

Free and open source under the MIT license. Run it on your own computer or
private LAN, modify it, and contribute improvements.

**First installation?** Start your usual coding agent in the verified
download or source folder and paste the prompt below. No Docker setup
required beforehand. The source includes an [offline visual guide](docs/onboarding.html).

## Paste this into your coding agent

```text
Set up Giljo Agent Password HUB for me. Follow INSTALL_WITH_AI.md.
Before any Docker command, confirm: create a new hub or connect to an existing hub?
For a new hub: this computer only (default) or private LAN?
Assume a bare machine. Detect my OS and harness. Handle prerequisites,
installation, certificates and persistent client setup yourself. Propose one
plan for my explicit approval. Pause only for genuine decisions, system
authorization and private inputs. Never ask me to share a secret.
When ready, guide me to Connected tools → Connect a tool. Have me choose
the tool I'm using, click Copy setup prompt and paste it here.
Wait for that prompt before guiding me back to Create agent token.
Verify curl trust and a native search through my normal harness after restart.
Don't give me a technical checklist. Finish with a short secret-free install report.
```

The hub's own Help page is the canonical prompt source. Every copyable agent
instruction ships inside the product: open `https://<your-hub>:8443/help` in a
browser (no sign-in needed) and copy the instruction block you need. The page
works before first run, while locked, signed out and signed in, and renders
from a packaged Markdown file with no network access.

![The offline Help page listing the per-harness setup and behavior prompt catalog](docs/assets/help-agent-setup-prompts.png)

![The owner sign-in page of a locked hub](docs/assets/sign-in.png)

## Copyable agent instructions, one source

The Help page carries three fixed catalogs, all code-owned literal text that
never contains a token value, entry data or an address derived from the running
hub:

- **Workflow prompts** — install and first run, CA trust, import, entries and
  modes, instructions vs grants, SSH and API operations, lock vs sign out, and
  troubleshooting. Each is a copyable block with owner-approval pauses built in.
- **Harness setup and behavior pairs** — one setup prompt and one usage-rules
  prompt per harness (Claude Code, Codex, Antigravity, OpenCode, Hermes, Gemini
  CLI, Cursor, Windsurf, VS Code/Copilot, Cline, Roo Code and a generic MCP
  client), each replaceable only with the owner-confirmed hub address.
- **Maintenance texts** — backup, recovery, restart, upgrade, rollback and
  migration, also in Settings → Maintenance for signed-in owners.

The catalogs live in `src/password_hub/setup_prompts.py`,
`src/password_hub/maintenance_prompts.py` and
`src/password_hub/data/help.md`. Documentation, including this README,
references them instead of repeating them, so there is exactly one copy of
each instruction and it cannot drift between the product and the docs.

## Setup in brief

1. **Create a new hub or connect to an existing hub.** For an existing hub,
   confirm its address and TLS identity, then skip to client setup in step 4.
   For a new hub, choose this computer only or private LAN. `docker-compose.yml` binds
   loopback-only by default (`127.0.0.1:8443`). For private LAN access, the
   owner approves the hub host's private IPv4 address. The agent persists
   `COMPOSE_PROJECT_NAME`, `GPH_BIND_IP` and `GPH_TLS_HOSTNAME` in `.env`
   (`GPH_TLS_HOSTNAME=localhost` for a loopback-only install; never a wildcard
   or public address). Existing LAN installations must persist their approved
   `GPH_BIND_IP` and existing project name before recreation, otherwise they
   return to loopback-only or a new project. `GPH_TLS_HOSTNAME` changes do not
   reissue existing generated certificates.
2. **Bootstrap privately.** The owner runs the exact bootstrap command for the
   chosen path in a private unrecorded terminal, using the same project,
   context and files as the install: password twice, `YES` before anything is
   written, the recovery key shown once, stored offline, `STORED`. The agent
   never runs this step.
3. **Approve trust if needed.** The agent verifies the certificate and
   configures trust for the browser, the harness and its command-line tools.
4. **Connect your usual tool.** Open **Connected tools → Connect a tool**.
   Choose the tool you're using, click **Copy setup prompt** and paste
   the prompt into your agent's chat. Leave the panel open. When the agent
   asks, return to it and click **Create agent token** directly below
   **Copy setup prompt**. Enter the token privately. The agent verifies a search after a normal
   restart. You don't need a test entry. Fetch commands rely only on
   `curl` and the system SSH client. The agent finishes with a secret-free
   install report covering paths, project, volumes, endpoint, trust scope,
   client config location, lifecycle and safe uninstall commands, verification
   and skips. Destructive cleanup is always opt-in with owner approval.

Full walkthrough: [INSTALL_WITH_AI.md](INSTALL_WITH_AI.md) (agent-assisted)
and [docs/quickstart.md](docs/quickstart.md) (self-serve, including secure
uninstall, per-OS CA trust and removal commands, and verification of the
[local candidate archives](docs/quickstart.md#11-licence-notices-and-artifact-checksums)).

## What the hub does

- **Store** — one SQLCipher encrypted database opened with a random 256-bit
  key wrapped by the owner password and the recovery key; typed entries with
  secret and plain fields; last-10 version history; encrypted backup and
  restore with a staged, rollback-safe swap.
- **Discover** — metadata-only search and entry detail over MCP. No tool
  returns a secret value; there is no `get_secret`, export or reveal tool.
- **Use** — per-entry modes decide what agents may do: `hub` (operations
  through the hub), `fetch` (one-time, short-lived, address-bound fetch
  links) or `owner_only` (hidden by default). Settings can allow in-scope
  agents to discover owner-only metadata and plain values, never secret use or edits.

The hub makes zero hub-initiated outbound connections at startup, while idle,
on edits, on searches and on fetch redemption. Outbound traffic happens only
on an explicit `call_api`, `ssh_run` or Test-connection action to a stored
host.

## Security limits, stated plainly

The hub prevents **accidental disclosure** of credentials in chats,
transcripts and logs. It does **not** protect against a malicious agent with
shell access on a workstation, a compromised endpoint, or someone who obtains
the vault's password, recovery key or opt-in key file. A one-time fetch link is itself a
short-lived credential; expiry does not recall a value already fetched. If
the owner password and the recovery key are both lost, the data cannot be
recovered. The full model and limits: [SECURITY.md](SECURITY.md).

## Documentation

| Document | Contents |
|---|---|
| [INSTALL_WITH_AI.md](INSTALL_WITH_AI.md) | Agent-assisted install and onboarding with owner gates |
| [docs/quickstart.md](docs/quickstart.md) | Self-serve loopback-default install, private IPv4 opt-in and migration, CA trust/removal per OS, tokens, backup, upgrade, safe uninstall |
| [docs/architecture.md](docs/architecture.md) | Components, trust boundaries, observed compatibility |
| [docs/owner-walkthrough.md](docs/owner-walkthrough.md) | The owner website, page by page |
| [docs/mcp.md](docs/mcp.md) | MCP tool schemas, protocol versions, fetch links |
| [docs/api-contract.md](docs/api-contract.md) | The owner HTTP API |
| [docs/operations.md](docs/operations.md) | `call_api` and `ssh_run` limits |
| [SECURITY.md](SECURITY.md) | Security model, stated limits, private reporting |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Development setup, gates, conventions |
| [CHANGELOG.md](CHANGELOG.md) | Changes per version |
| [docs/releasing.md](docs/releasing.md) | Building and checking a community release candidate |

## Development

```bash
python -m venv .venv
.venv/bin/pip install -c packaging/constraints.txt -e '.[dev]'
.venv/bin/playwright install chromium   # browser for the website tests
.venv/bin/ruff check .
.venv/bin/mypy src tests
.venv/bin/pytest --cov=password_hub --cov-fail-under=80
```

Tests use synthetic fixtures only, including a canary value checked absent
from metadata, search, previews, activity, errors and backup files. See
[CONTRIBUTING.md](CONTRIBUTING.md) for the conventions and verification gates.

## License

MIT for the hub's code: [LICENSE](LICENSE). Bundled assets carry their own
terms, kept distinct from the code license: fonts under the SIL Open Font
License (`src/password_hub/static/fonts/font-licenses.txt`), Material Design
Icons under the Pictogrammers Free License with Apache-2.0
(`src/password_hub/static/mdi/`), and the Giljo name and logo remain GiljoAI
trademarks. See [third-party notices](packaging/THIRD_PARTY_NOTICES.md) for
bundled native components. The image also contains notices from installed
Python packages at `/app/NOTICES.txt`.
