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
prefer `call_api` and `ssh_run` so the secret never leaves the hub, and to use
`use_secret` only when a tool on the machine needs the value:

> This is Giljo Agent Password HUB (APH), the owner's credential hub. Before asking the owner for any password, key or token, search here. Prefer `call_api` and `ssh_run` so the secret never leaves the hub. Use `use_secret` only when a tool on this machine needs the value. Run the returned command as given. Never print, echo, log or save a fetched value, never write it to a file unless the returned command does so, and never repeat it in a message.

## Tools

Owner-only entries are hidden by default. The owner's Settings toggle can enable
discovery of their metadata and plain values within reciprocal scope. It never
permits operations, fetch or maintenance on those entries.

Nine tools are exposed: `create_entry`, `update_entry_metadata`, `rotate_secret`,
`request_retirement`, `search`, `get_entry`, `use_secret`, `call_api` and
`ssh_run`. No tool returns a secret value, and there is no `get_secret`, export or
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
kind, description; plain fields include `value`, secret fields never do), and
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
call; `sudo=true` requires `allow_sudo` and supplies a stored sudo password on
stdin. With a stored sudo password the whole command, also pipes and redirects, runs
as root in `sh`, so do not start it with sudo options. For another user, write
`sudo -u NAME COMMAND` inside the command. Output is capped and entry secrets are redacted. Defaults: `sudo=false`,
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
