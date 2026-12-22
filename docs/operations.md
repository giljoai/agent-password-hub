# Hub-side operations engine

Service-layer modules implementing hub-side operations. The application wires these
objects onto the owner HTTP API (`docs/api-contract.md`) and the MCP tools
`call_api`/`ssh_run` (`docs/mcp.md`); `app.state.hub.api_call` and
`app.state.hub.ssh_ops` are the public entry points.

Owner API surfaces: SSH key generate/import (returns only the public key plus a
copyable instruction), Test connection, host-key status/acceptance, per-entry API
settings (`base_url`, `attach_mode`, header/query attachment fields, `allow_writes`),
per-entry SSH settings (`allow_sudo`, `sudo_password`, and `linked_ssh_entry` for
sudo/Linux admin entries), and owner-invoked `api-call`/`ssh-run` endpoints. MCP
`call_api(entry, field, method, path, query, headers, body)` and
`ssh_run(entry, command, sudo, timeout_seconds)` reuse the phase 1 engines directly
and re-check the bearer token, token scoping and `HUB_LOCKED` on every call. SSH
fetch templates (`curl -fsS LINK | ssh-add -t 300 -` and the `curl.exe` PowerShell
variant) are available only when the owner enables `fetch` on that SSH entry.

## `ApiCallEngine` (`password_hub.api_call`)

`async call_api(entry_ref, *, field=None, method="GET", path="/", query=None,
headers=None, body=None, token=None, source_address=None, client=None)` returns
`{status, headers, body, truncated}`.

- Sends only to the scheme/host of the entry's `base_url`; an absolute or
  protocol-relative `path` is refused with `HOST_MISMATCH`.
- Redirects are never followed (`REDIRECT_REFUSED`).
- Per-entry `allow_writes` (plain field, default false) gates non-GET/HEAD calls
  (`WRITES_NOT_ALLOWED`).
- Invocation modes from the entry's `attach_mode` plain field: `bearer` (default),
  `basic` (optional plain `username`), `header` (`header_name` or
  `custom_header_name`, optional `header_prefix`) or `query` (`query_param_name`,
  default `api_key`).
- Agent-supplied `Host`, the credential header, or the credential query parameter
  cannot be overridden (`HEADER_OVERRIDE_REFUSED`); a `path` carrying a query string
  is rejected so the check cannot be bypassed.
- Every secret value on the entry is replaced with `[redacted]` in the response
  body and returned headers; `Set-Cookie` and hop-by-hop headers are filtered out.
- Response body is capped at `call_api_body_limit_bytes` (default 1 MB) with a
  `\n[response truncated]` marker; timeout uses `call_api_timeout_seconds`
  (default 30 s).

## `SshEngine` (`password_hub.ssh_ops`)

- `generate_key(entry_ref)` creates an Ed25519 key pair, stores the private key in
  the entry's `private_key` secret field and returns only the public key and
  fingerprint.
- `import_key(entry_ref, private_key)` validates the key, stores it and returns the
  public key. Passphrase-protected keys raise `PASSPHRASE_PROTECTED_KEY`; malformed
  keys raise `BAD_KEY_FORMAT`.
- `test_connection(entry_ref)` connects with key-only AsyncSSH auth, runs `true`
  and records/verifies the host key. The pinned key lives in `ssh_host_keys`.
- `ssh_run(entry_ref, command, *, sudo=False, timeout_seconds=None, token=None,
  source_address=None)` returns `{exit_code, stdout, stderr, truncated}`.
  - `ssh_run` requires an existing pinned host key; if none is pinned it refuses
    with `HOST_KEY_UNVERIFIED` and the owner must run `test_connection` first.
  - A changed host key raises `HOST_KEY_CHANGED` and records the new key as pending;
    `accept_new_host_key(entry_ref)` is the owner action that pins it.
  - `sudo=true` requires the entry's `allow_sudo` plain field (default false,
    `SUDO_NOT_ALLOWED`). If a `sudo_password` secret exists it is sent on channel
    stdin (never in the command line) and redacted from output. The whole command
    then runs under sudo in `sh -c`, after leftover stdin is thrown away. A sudoers
    rule that allows only some commands does not fit this; use a passwordless rule
    and store no password. Without a stored password,
    `sudo -n` is used.
  - Output is capped at `ssh_run_output_limit_bytes` (default 1 MB) with
    `\n[output truncated]`; timeout defaults to 60 s and cannot exceed the hub
    `ssh_run_timeout_seconds` limit.
  - All entry secrets are redacted from stdout, stderr and errors.

## Activity

`call_api`, `ssh_run`, `test_connection`, `ssh_key_generated`, `ssh_key_imported`
and `host_key_accepted` are recorded using the existing activity table with
action/outcome/entry/field/token/source-address metadata only — never request
bodies, command strings, output, headers with credentials or secret values.
