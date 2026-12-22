# Giljo Agent Password HUB — MCP endpoint and one-time fetch links

## Pinned SDK and protocol versions

- Official MCP Python SDK: `mcp==2.3.0` (pinned exactly in `pyproject.toml`).
- Transport: Streamable HTTP only at `POST /mcp` (JSON responses). No stdio server
  and no legacy HTTP+SSE primary transport.
- Supported MCP protocol versions (reported by `mcp_types.version`):
  `2024-11-05`, `2025-03-26`, `2025-06-18`, `2025-11-25`, `2026-07-28`
  (`LATEST_HANDSHAKE_VERSION=2025-11-25`, `LATEST_MODERN_VERSION=2026-07-28`).

## Authentication

Every HTTP request to `/mcp` must send a static agent bearer token:

```
Authorization: Bearer <token>
```

The token is verified on every request against the core token store
(`Vault.verify_token`); it is checked again in every tool call. Revoked or unknown
tokens get HTTP 401 with a structured error (`TOKEN_INVALID`). A token whose end
date has passed gets the same status and code, and only the holder of that token
reads that it has ended. The agent must then stop and tell the owner, not retry in
a loop: the owner can choose a new end date on the tool's page under Connected tools, and its value
stays the same. This answer has no `WWW-Authenticate` header, although RFC 9110 asks for
one: with any value of it, Codex hides the text and tells the user to log in, and there is
no login. A request without a token gets the header.

Not every client shows the text of a 401 answer:

| Client | At the start | When the token ends during a session |
|---|---|---|
| Claude Code 2.1.319 | `claude mcp list` shows the text. The session shows only "failed" | Only that the hub rejected the Authorization header |
| Codex 0.179.0 | Shows the text | Shows the text |
| Python MCP client 2.3.0 | "Server returned an error response" | The same |

An API call or SSH command that already started may finish. Per-token
`entry_limit` (token `entry_scope`), per-entry `allowed_token_ids` and retired
state are enforced by the core agent-scoped operations, including the
entry-targeted maintenance tools (which additionally require their independent
owner grant and a non-owner-only entry). When the vault is locked, tool calls
return a clear `HUB_LOCKED` tool error. There is no OAuth server.

## Server instructions

Sent at initialization from the owner-editable settings text
(`SettingsService.get_server_instructions()`); the default text tells agents
to search the hub before asking the owner for any password, key or token, to
prefer `call_api` and `ssh_run` so the secret never leaves the hub, to use
`run_with_secret` to run a program on the machine with a secret, and to use
`use_secret` only when a program needs the value on stdin or as a file:

> This is Giljo Agent Password HUB (APH), the owner's credential hub. Before asking the owner for any password, key or token, search here. Prefer `call_api` and `ssh_run` so the secret never leaves the hub. To run a program on this machine with a secret, use `run_with_secret`. Use `use_secret` only when a program needs the value on stdin or as a file. Run the returned command as given. Never print, echo, log or save a fetched value, never write it to a file unless the returned command does so, and never repeat it in a message.

## Tools

Owner-only entries are hidden by default. The owner's Settings toggle can enable
discovery of their metadata and plain values within reciprocal scope. It never
permits operations, fetch or maintenance on those entries.

Ten tools are exposed: `create_entry`, `update_entry_metadata`, `rotate_secret`,
`request_retirement`, `search`, `get_entry`, `use_secret`, `run_with_secret`,
`call_api` and `ssh_run`. No tool returns a secret value, and there is no `get_secret`, export or
reveal tool. Every tool call re-verifies the bearer token, applies token entry
limits, entry `allowed_token_ids`, active and hub-mode checks, and returns
`HUB_LOCKED` as a tool error while the vault is locked, and `DB_BUSY` while another
process uses the database (wait a moment and try again). `DISK_FULL` and `DISK_ERROR` mean
that the hub cannot write to its disk: tell the owner. An unexpected error gives only
`Error executing tool <name>`; the hub log has its type and place, never its text.

`call_api` and `ssh_run` return `ACTION_NOT_RECORDED` if the action was sent, but the
hub then could not complete its record, for example because the vault was locked
meanwhile. The text says whether the action ran or may have run. It never contains
remote output. Do not repeat the action before you check its result. An error before
anything was sent stays `DB_BUSY`, `DISK_FULL` or `HUB_LOCKED`.

If the agent cancels such a call or closes the connection, the remote action may still
run. The Activity page shows the call in every case. If the hub itself stopped waiting,
the outcome is `error`. Otherwise the call runs on, and the hub records its real outcome
when the other server answers.

### `search(query)`

Forgiving, case-insensitive match on names, aliases, descriptions, usage notes and
plain field labels. Ranked metadata only, no values.

Input schema:

```json
{
  "type": "object",
  "properties": {"query": {"title": "Query", "type": "string"}},
  "required": ["query"]
}
```

Result (JSON text): `{"results": [{"id", "name", "type", "description",
"environment", "allowed_modes"}]}`.

### `get_entry(entry)`

Full non-secret detail of one active entry. `entry` accepts an entry name or ID.

Input schema:

```json
{
  "type": "object",
  "properties": {"entry": {"title": "Entry", "type": "string"}},
  "required": ["entry"]
}
```

Result (JSON text): `id`, `name`, `aliases`, `type`, `type_display_name`,
`description`, `usage_notes`, `environment`, `allowed_modes`, `fields` (label,
kind, description; plain fields include `value`, secret fields never do),
`ask_first` (true if the owner must allow each use, see "Ask me first" below) and
`how_to_use` guidance.

### `use_secret(entry, field, shell)`

Issues a one-time fetch link for a field of a fetch-enabled, active entry that is
not `owner_only`. `shell` is `bash` or `powershell` (PowerShell templates use
`curl.exe`). The link token has 256 bits of randomness, is single use, defaults to
60 seconds lifetime (owner-configurable 15–300 s), and is bound to the field,
requesting agent token and MCP request source IP unless the owner disabled address
binding.

Input schema:

```json
{
  "type": "object",
  "properties": {
    "entry": {"title": "Entry", "type": "string"},
    "field": {"title": "Field", "type": "string"},
    "shell": {"title": "Shell", "type": "string"}
  },
  "required": ["entry", "field", "shell"]
}
```

Result (JSON text): `entry`, `field`, `shell`, `command` (ready-to-run template
with the `https://<hub>/t/<token>` link substituted), `expires_at`,
`lifetime_seconds`, and `handling_rules`. It contains no secret value.

### `run_with_secret(entry, command, shell, env)`

Runs a program on the agent's machine with secrets of a fetch-enabled, active entry
that is not `owner_only`. The agent gives its own command line as `command`. The hub
returns one ready-to-run line. The access rules, the links, their binding and their
lifetime are the same as for `use_secret`.

- `shell` is `bash` or `powershell` (the PowerShell line uses `curl.exe`).
- `env` maps each variable name to a field label, for example
  `{"PGPASSWORD": "password"}`. Without `env`, every secret field is set, and each name
  is the label in upper case with `_` for every character that is not a letter or a
  digit. The call is refused if that gives a name that starts with a digit, or the same
  name twice. Pass `env` then.
- A name must match `[A-Za-z_][A-Za-z0-9_]*`, have at most 64 characters, not start
  with `_aph_`, and not be a read-only variable of bash (`UID`, `EUID`, `PPID`,
  `BASHOPTS`, `SHELLOPTS`, `BASH_VERSINFO`). At most 16 names. For PowerShell, two names
  that differ only in case are refused.
- `command` must not be empty, must not contain a NUL character and has at most
  8000 characters.

Everything is checked before the first link is made. The hub makes one one-time link
for each variable.

What the returned line does:

- It fetches each value with `curl -fsS` (TLS is verified, no insecure flag) and sets
  it only in the environment of the agent's command. It prints no value and writes
  none to disk.
- If a fetch fails (a used or expired link answers HTTP 410) or a value is empty, it
  stops and does not run the command. The bash line ends with exit code 97. The
  PowerShell line throws an error. Call the tool again for new links.
- bash: the line is a subshell that runs `bash -c '<command>'`, so the command text
  is passed unchanged, nothing stays in the calling shell, and the line ends with the
  command's exit code. The line also runs in `sh`; it still needs `bash` for the command.
- PowerShell: the command runs as a script block in the same session. The line keeps
  the old value of each variable and puts it back when the command ends, also after an
  error. `$LASTEXITCODE` is the program's exit code. The line does not call `exit`.
- A variable cannot hold a NUL character, and trailing line ends of a value are
  removed. For a key file or other binary value, use `use_secret`.

The value is in the environment of the program. A program can print its environment,
and so can its child programs. The tool keeps the value out of the chat. It does not
keep the value from the machine that runs the line.

Input schema:

```json
{
  "type": "object",
  "properties": {
    "entry": {"title": "Entry", "type": "string"},
    "command": {"title": "Command", "type": "string"},
    "shell": {"title": "Shell", "type": "string"},
    "env": {"anyOf": [{"additionalProperties": {"type": "string"}, "type": "object"}, {"type": "null"}], "default": null, "title": "Env"}
  },
  "required": ["entry", "command", "shell"]
}
```

Result (JSON text): `entry`, `shell`, `command` (the ready-to-run line with a
`https://<hub>/t/<token>` link for each variable), `env_names`, `expires_at` (the
earliest end of a link), `lifetime_seconds` and `handling_rules`. It contains no
secret value. Tool metadata: `contract_version` `2026-12-run-with-secret-1`.

### `call_api(entry, field, method, path, query, headers, body)`

Hub-side API call to the entry's stored base URL. The secret is attached by the
hub and never returned. Only the entry base URL scheme/host is contacted, redirects
are not followed, writes require `allow_writes`, and entry secrets are redacted
from response headers and body. Defaults: `field` selects the default token
field, `method="GET"`, `path="/"`; `query` and `headers` are objects. `body`
accepts plain/form text, a JSON object, a JSON array, or null. A JSON object or
array is serialized with `json.dumps` and sent as JSON text; when the caller did
not set a `Content-Type` header, `Content-Type: application/json` is added. A
caller-supplied `Content-Type` wins. Plain text and form text are sent
unchanged and get no automatic `Content-Type`. Result (JSON text):
`{"status", "headers", "body", "truncated"}`.

JSON usage example:

```json
{"entry": "Example API", "field": "token", "method": "POST",
 "path": "/v1/items", "body": {"name": "demo", "tags": ["a", "b"]}}
```

A JSON object or array given as text is parsed and re-serialized, so whitespace
and number formatting can change (for example `{"a":1}` is sent as `{"a": 1}`).
The JSON text `null` is treated as no body; scalar JSON text and other text are
sent unchanged. Do not use this path for APIs that sign exact request bytes.

Input schema:

```json
{
  "type": "object",
  "properties": {
    "entry": {"title": "Entry", "type": "string"},
    "field": {"anyOf": [{"type": "string"}, {"type": "null"}], "default": null, "title": "Field"},
    "method": {"default": "GET", "title": "Method", "type": "string"},
    "path": {"default": "/", "title": "Path", "type": "string"},
    "query": {"anyOf": [{"additionalProperties": true, "type": "object"}, {"type": "null"}], "default": null, "title": "Query"},
    "headers": {"anyOf": [{"additionalProperties": {"type": "string"}, "type": "object"}, {"type": "null"}], "default": null, "title": "Headers"},
    "body": {"anyOf": [{"type": "string"}, {"type": "object"}, {"type": "array"}, {"type": "null"}], "default": null, "title": "Body"}
  },
  "required": ["entry"]
}
```

### `ssh_run(entry, command, sudo, timeout_seconds)`

Hub-side SSH command using the stored key and pinned host key. One command per
call; `sudo=true` requires `allow_sudo` and runs `sudo -n COMMAND`. The hub stores
no sudo password and sends none, so sudo works only with a passwordless sudo rule
on the server. Without one the result carries sudo's own message in `stderr` (for
example `sudo: a password is required`) and a non-zero `exit_code`. Only the first
command runs under sudo; a pipe or redirect after it runs as the login user. With
`allow_sudo` the agent has every admin right the server's rule gives. No command
gets stdin. Output is capped and entry secrets are redacted. Defaults: `sudo=false`,
`timeout_seconds=null` (hub default 60 s, capped at the hub maximum). Result (JSON
text): `{"exit_code", "stdout", "stderr", "truncated"}`.

Input schema:

```json
{
  "type": "object",
  "properties": {
    "entry": {"title": "Entry", "type": "string"},
    "command": {"title": "Command", "type": "string"},
    "sudo": {"default": false, "title": "Sudo", "type": "boolean"},
    "timeout_seconds": {"anyOf": [{"type": "number"}, {"type": "null"}], "title": "Timeout Seconds"}
  },
  "required": ["entry", "command"]
}
```

## Ask me first (owner approval)

The owner can turn on "Ask me first" for an entry. `get_entry` then returns
`"ask_first": true`. For such an entry `call_api`, `ssh_run` and `use_secret` do
nothing until the owner allows that exact call on the hub website. The hub checks
this after the normal access checks and before it connects anywhere or makes a link.

| Error code | Meaning | What the agent should do |
|---|---|---|
| `APPROVAL_REQUIRED` | The owner did not allow this call yet. Nothing was sent and no link was made. The request now waits on the owner's Approvals page | Tell the owner what you want to do and ask for the yes. Then send the same call again, with the same arguments |
| `APPROVAL_REFUSED` | The owner refused this call. The same call stays refused for 10 minutes | Stop. Ask the owner what to do |
| `APPROVAL_LIMIT` | 20 requests of this token already wait | Wait until the owner decides them, or until they end |

Rules:

- An approval is for one call. It covers the tool, the entry, the token and every
  argument that changes what happens: for `ssh_run` the `command` and `sudo`, for
  `call_api` the `field`, `method`, `path`, `query`, `headers` and `body`, for
  `use_secret` the `field` and `shell`. `timeout_seconds` is not part of it. A call
  with any other value is a new request.
- An approval works one time. The next identical call needs a new one.
- A request waits 10 minutes for the owner. After the yes, the agent has 5 minutes to
  send the call again.
- A request or approval ends when the token is revoked or ends, when the entry is
  retired, and when the owner changes the entry.
- The owner sees the tool name, the entry, the token name, the source address and a
  short text: the command, the method and path with the query, the header names, the
  body size and the start of the body, or the field label. Known secret values of the entry are replaced in
  that text. Do not put a secret into a command or a path.
- The owner's own runs on the website and in the owner API are never held.

## One-time fetch endpoint

`GET /t/<token>`

- Valid: HTTP 200, bare value as `text/plain`, `Cache-Control: no-store`, nothing
  else.
- Reused, expired, wrong source address, unknown, revoked/ended/out-of-scope token,
  or entry no longer fetchable: HTTP 410 with no detail body. The refusal is
  recorded as a `link_refused` warning in the activity log without any value.
- Rate limited per link and per source IP (`fetch_per_link_per_minute`,
  `fetch_per_ip_per_minute`).
- `owner_only` and retired entries can never be fetched. Values are stored only
  hashed in `fetch_links`; no value is recorded in links or activity.

## Factory wiring

`password_hub.app.create_full_app(...)` (and `create_full_app_from_env`) mounts the
owner API under `/api/v1` (including the SSH/API operation endpoints in
`docs/api-contract.md`), the fetch router at `/t/{token}`, and the MCP endpoint at
`/mcp`. `create_app(...)` remains the owner-only app factory. The hub initiates no
outbound connections except explicit `call_api`, `ssh_run` or Test connection calls
to stored hosts. Example calls and local test fixtures live in
`scripts/local_test_api_fixture.py` and `scripts/local_test_ssh_fixture.py`.
