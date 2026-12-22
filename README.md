<p align="center">
  <img src="docs/assets/gil-key-readme.svg" alt="Giljo Agent Password HUB key" width="300">
</p>

<h1 align="center">Giljo Agent Password HUB</h1>

<p align="center">
  <strong>Let your AI agents log in without pasting secrets into chat.</strong><br>
  A simple, self-hosted secrets manager for AI coding agents on your private LAN.
</p>

<p align="center">
  <img alt="License MIT" src="https://img.shields.io/badge/license-MIT-FFC300?style=flat-square&labelColor=12202E">
  <img alt="Self-hosted on a private LAN" src="https://img.shields.io/badge/self--hosted-private%20LAN-FFC300?style=flat-square&labelColor=12202E">
  <img alt="Protocol MCP" src="https://img.shields.io/badge/protocol-MCP-FFC300?style=flat-square&labelColor=12202E">
  <img alt="Runs in Docker" src="https://img.shields.io/badge/runs%20in-Docker-FFC300?style=flat-square&labelColor=12202E">
  <img alt="Status 1.0.0 release candidate" src="https://img.shields.io/badge/status-1.0.0%20release%20candidate-FFC300?style=flat-square&labelColor=12202E">
</p>

<p align="center">
  <a href="#install-in-one-paste">Install</a> ·
  <a href="#what-it-does">What it does</a> ·
  <a href="#security-limits-stated-plainly">Security</a> ·
  <a href="docs/owner-walkthrough.md">Walkthrough</a> ·
  <a href="#contributing">Contribute</a> ·
  <a href="SECURITY.md">Report a problem</a>
</p>

---

## Why

Agents need passwords, API keys and SSH logins to do real work. Today that
usually means pasting them into chat, where they end up in transcripts and logs.

The hub keeps them in one encrypted place. Agents find an entry by name and
ask the hub to use it. You decide, per entry and per tool, what is allowed.

It is not a personal password manager: no browser autofill, phone app or
sharing. One owner, one Linux container, one encrypted database.

## What this is

- **A LAN tool.** Run it on your own computer or private network. Do not put
  it on the public internet.
- **A very simple secrets manager for agents.** Store a secret one time, let
  agents find it by name, and let them use it without a paste into chat.
- **Free and open.** MIT license. Use it, change it and ship it as you like.
- **A starting point, not a fortress.** It ships with plain defaults and tools
  to make it stricter: a rule per entry, access per tool, and **Ask me first**.
  How far you harden it is in your hands, for your network and your risk. It
  has had no outside security review. Read the
  [limits](#security-limits-stated-plainly) before you store real secrets.
- **Open to help.** Fixes, hardening ideas and new entry types are welcome.
  See [Contributing](#contributing).

<table>
  <tr>
    <th width="50%">Without the hub</th>
    <th width="50%">With the hub</th>
  </tr>
  <tr>
    <td valign="top">

```
You:   Deploy to the staging server.
Agent: I need the SSH password.

You:   mucking around with various
and inconsistent ways of getting the 
agent to read a secret/password/APIkey.  
Often times refusing, never doing it 
the same way between harnesses.

Agent: Thanks. Connecting...
```

The password now lives in the chat, the transcript and maybe the logs.

</td>
    <td valign="top">

```
You:   Deploy to the staging server.
Agent: Found "staging server" in the hub.
       Running the deploy through it...
       Done.
```

The agent never saw the password. The hub's Activity page shows each use.

</td>
  </tr>
</table>

<table>
  <tr>
    <td width="33%" valign="top">
      <h3>Store</h3>
      One encrypted database. Typed entries, the last 10 versions of each,
      encrypted backup and restore.
    </td>
    <td width="33%" valign="top">
      <h3>Discover</h3>
      Agents search by name and see only safe details: names, descriptions
      and plain fields.
    </td>
    <td width="33%" valign="top">
      <h3>Use</h3>
      The hub makes the API call or runs the SSH command itself. Or, if
      you allow it, the agent runs a program with the secret in it. The
      secret stays out of the chat.
    </td>
  </tr>
</table>

## Works with

Claude Code · Codex · Gemini CLI · Cursor · Windsurf · VS Code with Copilot ·
Cline · Roo Code · OpenCode · Antigravity · Hermes · any MCP client

## Install in one paste

Open your usual coding agent in the verified download or source folder and
paste this. You don't need Docker set up first.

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

Prefer to do it yourself? Follow the [quickstart](docs/quickstart.md), or open
the [offline visual guide](docs/onboarding.html).

<p align="center">
  <img src="docs/assets/help-agent-setup-prompts.png" alt="The hub's Help page with a setup prompt and a behavior prompt for each tool" width="760">
</p>

<details>
<summary><strong>Setup in brief</strong> (four steps)</summary>

1. **Create a new hub or connect to an existing one.** For an existing hub,
   confirm its address and certificate, then skip to step 4. A new hub listens
   on this computer only (`127.0.0.1:8443`) unless you approve the host's
   private IPv4 address for LAN access. The agent keeps `COMPOSE_PROJECT_NAME`,
   `GPH_BIND_IP` and `GPH_TLS_HOSTNAME` in `.env`, so later updates keep the
   same project and address.
2. **Set your owner password privately.** You run one command in your own
   private terminal: password twice, `YES` before anything is written, then the
   recovery key, shown once. Store it offline and type `STORED`. The agent
   never runs this step.
3. **Approve certificate trust** for your browser, your tool and its
   command-line helpers, if needed.
4. **Connect your tool.** Open **Connected tools → Connect a tool**, choose the
   tool you're using, click **Copy setup prompt** and paste it into your
   agent's chat. When the agent asks, return to the panel and click
   **Create agent token**. Enter the token privately. The agent checks a search
   after a normal restart and ends with a short install report that holds no
   secrets.

Full details: [INSTALL_WITH_AI.md](INSTALL_WITH_AI.md) (agent-assisted) and
[docs/quickstart.md](docs/quickstart.md) (by hand, including certificate trust
and removal per OS, safe uninstall and
[checksums for the release archives](docs/quickstart.md#11-licence-notices-and-artifact-checksums)).
</details>

<details>
<summary><strong>Every agent instruction lives in the product</strong></summary>

The hub's Help page is the one source for every copyable instruction. Open
`https://<your-hub>:8443/help` in a browser; no sign-in is needed. It works
before first run, while locked and while signed out, with no network access.

- **Workflow prompts:** install, certificate trust, import, entries and modes,
  SSH and API use, lock and sign out, troubleshooting.
- **A setup prompt and a behavior prompt per tool:** for every tool listed above.
- **Maintenance texts:** backup, recovery, restart, upgrade, rollback and
  migration. Also in **Settings → Maintenance**.

None of them ever contains a token, entry data or your hub's address. This
README repeats only the install prompt above.
</details>

## What it does

| | |
|---|---|
| **One encrypted vault** | SQLCipher database with a random 256-bit key, unlocked by your password or your recovery key |
| **Per-entry rules** | `hub` (the hub does the work), `fetch` (a one-time link that gives out the real value) or `owner_only` (hidden) |
| **Ask me first** | A switch per entry: you allow each agent use on the website |
| **Per-tool access** | Each connected tool sees only the entries you allow |
| **Quiet by default** | No outbound traffic unless an agent or you ask for a stored host |
| **Owner website** | Sign in, add entries, connect tools, see activity, back up and restore |

<p align="center">
  <img src="docs/assets/sign-in.png" alt="The owner sign-in page of a locked hub" width="420">
</p>

## Security limits, stated plainly

The hub stops **accidental disclosure** of credentials in chats, transcripts
and logs. It does **not** protect against a malicious agent with shell access,
a compromised computer, or someone who gets your password, recovery key or
opt-in key file.

- **Through the hub** is the safest way: the hub uses the secret for the agent.
- **A one-time link gives the real secret to a program on the agent's computer.**
  It stays out of the chat, but the agent can read it there. Links are on by
  default for API keys, databases, file credentials and "other" entries. Turn
  them off per entry if you do not need them.
- **Ask me first** is a switch per entry. With it on, you allow each agent use on
  the hub website before the hub does it. It is off by default.
- **An agent with SSH access can run any command that login allows.** Give it a
  login with few rights.
- **The hub stores no sudo password.** Allow sudo works only with a passwordless
  sudo rule that you set on the server, and it gives the agent every admin right
  of that rule. Keep the rule narrow. Sudo is off by default.

Lose both the password and the recovery key, and the data is gone.
Full model: [SECURITY.md](SECURITY.md).

<details>
<summary><strong>Documentation</strong></summary>

| Document | Contents |
|---|---|
| [INSTALL_WITH_AI.md](INSTALL_WITH_AI.md) | Agent-assisted install with owner approvals |
| [docs/quickstart.md](docs/quickstart.md) | Install by hand, private LAN opt-in, certificate trust, tokens, backup, upgrade, uninstall |
| [docs/owner-walkthrough.md](docs/owner-walkthrough.md) | The owner website, page by page |
| [docs/architecture.md](docs/architecture.md) | Components and trust boundaries |
| [docs/mcp.md](docs/mcp.md) | MCP tools, protocol versions, fetch links |
| [docs/api-contract.md](docs/api-contract.md) | The owner HTTP API |
| [docs/operations.md](docs/operations.md) | `call_api` and `ssh_run` limits |
| [SECURITY.md](SECURITY.md) | Security model, limits, private reporting |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Development setup and checks |
| [CHANGELOG.md](CHANGELOG.md) | Changes per version |
| [docs/releasing.md](docs/releasing.md) | Building and checking a release candidate |
</details>

<details>
<summary><strong>Development</strong></summary>

```bash
python -m venv .venv
.venv/bin/pip install -c packaging/constraints.txt -e '.[dev]'
.venv/bin/playwright install chromium   # browser for the website tests
.venv/bin/ruff check .
.venv/bin/mypy src tests
.venv/bin/pytest --cov=password_hub --cov-fail-under=80
```

Tests use made-up data only, including a canary value that must never show up
in search, previews, activity, errors or backups. See
[CONTRIBUTING.md](CONTRIBUTING.md).
</details>

## Contributing

Contributions are welcome: bug fixes, hardening ideas, tests, docs and support
for more agent tools. Start with [CONTRIBUTING.md](CONTRIBUTING.md). Report a
security problem in private, as [SECURITY.md](SECURITY.md) says, not in a public
issue.

This is a community project with no paid support. You run it and you own the
result, so check it against your own needs.

## License

MIT for the hub's code: [LICENSE](LICENSE). Bundled parts keep their own terms:
fonts under the SIL Open Font License, Material Design Icons under the
Pictogrammers Free License with Apache-2.0, and native components listed in the
[third-party notices](packaging/THIRD_PARTY_NOTICES.md). The image also holds
notices from installed Python packages at `/app/NOTICES.txt`. The Giljo name
and logo are GiljoAI trademarks.

<p align="center"><sub>Made by GiljoAI · AI with human direction</sub></p>
