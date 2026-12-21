# Install with your coding agent

Paste the README prompt into your harness from the verified checkout or build. Follow
this procedure as the agent. Stop on any mismatch rather than guessing.

**You own the installation.** Assume a bare machine. Do the work and check
the result yourself. Never turn the steps below into a user checklist.
Reuse decisions already given. Offer one plain-language plan covering the
target, access, downloads, permissions, browser trust, curl trust and actual
client profile. Explain if adding a CA would affect other apps or users.
Include the exact endpoint, server name and scope for confirmation
without asking the owner to invent technical values. Ask again only when
an action exceeds that plan, requires OS approval or involves private input.
Never request passwords, keys, tokens, terminal output or screenshots.
If starting with only a download address, use the approved origin and
revision. Fetch the verified bundle using native download and archive tools,
or install Git from the OS package source if a checkout is required. Never
invent a repository, branch or image URL. Do not execute downloaded helpers
until you have verified their source and integrity.

## 1. Confirm the target before Docker

Before running any Docker command, ask: **Create a new hub or connect to an
existing hub?** Until confirmed, stay in the
authorized checkout. Never search home directories, profiles or credentials,
probe guessed listeners, or infer consent from installed software. Do not
inspect other vaults or logs.

- Existing hub: require confirmation of server identity, exact HTTPS endpoint
  including port, trusted certificate or CA, client profile and intended actions
  before contact or configuration. Verify TLS, then go to section 5; do not run
  Docker commands against or inspect its containers, volumes, host paths or
  data, and limit the final report to known client-side information (endpoint,
  TLS trust scope, client config location, verification and skips). Never
  start, restart, bootstrap or replace an existing installation.
- New hub: never contact or stop an existing service. Continue to section 2.

## 2. Choose who can connect to the new hub

Ask: **This computer only or private LAN?**

- This computer only (default): use `127.0.0.1:8443`. On a VM this means
  inside the VM.
- Private LAN: get explicit approval for the hub host's private IPv4 address
  and set `GPH_BIND_IP` to it. Never use a wildcard or public address.

Detect the OS, architecture, login user, local vs remote shell, WSL vs
Windows, desktop vs headless, and where the harness actually runs. A remote
VM's loopback is unreachable from a host desktop. Confirm host, local Docker
context, storage, project name and certificate identity. `GPH_TLS_HOSTNAME`
controls the certificate, not the binding.

### Prepare the machine yourself

Check before installing. Use the platform's signed packages and current
official installation instructions. Never pipe an installer into a shell.
Keep a record of what you changed. Only install missing components.

- **Linux:** identify the distribution from `/etc/os-release`. On Ubuntu
  check `apt-cache policy docker.io docker-compose-v2 python3 ca-certificates curl`
  and install available missing packages from the distro if compatible. On
  other distributions use the matching package manager and Docker Engine
  instructions for that distribution. Don't mix vendor and distro packages.
  Check daemon state and start the approved local engine. Prefer an existing
  working rootless context. For a rootful engine use the approved OS privilege
  prompt for Docker operations if needed. Never run the harness as root.
  Docker socket access is effectively root access: **never** use `setfacl`,
  `chmod`, or automatic group changes. If group membership was already
  approved but `id -nG` differs from `id -nG "$USER"`, use a fresh authorized
  login or a scoped Docker invocation. Restarting a TUI won't refresh groups.
  On a fresh Ubuntu host with no group access, use `sudo docker --context default`
  consistently for the approved install, including bootstrap. Keep the project
  files owned by the login user. Never elevate the pairing helper.
- **Windows:** use native PowerShell. Check virtualization, `wsl --status`,
  `wsl -l -v` and Docker Desktop in Linux container mode. Use the official
  Docker Desktop installer or `winget install --exact --id Docker.DockerDesktop`
  when required. Enable/update WSL 2 only when needed and approved. Start
  Desktop, wait for engine readiness, and verify integration in the chosen
  distro if running inside WSL. Don't install a second engine. Keep the client
  profile and trust on the side that runs the harness. Use `py -3` or the
  installed Python executable. Use PowerShell argument arrays, absolute
  Windows paths, `Get-FileHash` and `curl.exe`; never paste Bash into PowerShell.
- **macOS:** check `uname -m`, choose the matching signed Docker Desktop
  build, or use an existing approved compatible runtime. Use the official
  installer or existing Homebrew (`brew install --cask docker-desktop`).
  Start Desktop, wait for Linux containers, and confirm the active context.
  Don't assume Homebrew, developer tools or GNU utilities are installed.

Use Python 3.10+ for `scripts/setup_station.py` (standard library only).
If missing, install it via the platform's supported package source with
the same approval. Git is needed only for a checkout. Don't install the app's
Python dependencies on the host. Group privileged steps in one OS-native
authorization where possible. For a required reboot, sign-in, license dialog
or UAC prompt, record the next unfinished step and resume by checking state.

Run `python3 scripts/setup_station.py doctor --context <approved-context>`
as the user who will run Docker. It checks actual daemon access, local context,
Linux containers and Compose v2+. Fix failures before writing settings. If
elevation is needed, verify the same local engine and project under that
approved identity using `sudo docker --context default info --format '{{.OSType}} {{.ServerVersion}}'`
and `sudo docker --context default compose version` (Linux containers and
Compose v2+). Never change the default context globally. Use native
equivalents for the Bash examples below.

## 3. New installation (loopback by default)

Only after the owner approves the host, storage, project name, certificate name
and access boundary. Persist deployment settings in `.env` beside
`docker-compose.yml` (settings only — never passwords, keys or tokens) so
recreation and upgrades keep them. Preserve unrelated entries if `.env`
already exists.

```dotenv
# .env beside docker-compose.yml — settings only, never secrets
COMPOSE_PROJECT_NAME=giljo-agent-password-hub
GPH_BIND_IP=127.0.0.1
GPH_TLS_HOSTNAME=localhost
```

Persist `COMPOSE_PROJECT_NAME` so lifecycle commands in a fresh shell select the
same explicit project (`docker compose --env-file .env -f docker-compose.yml ...`
reads it from `.env`). Use `GPH_BIND_IP=127.0.0.1` and
`GPH_TLS_HOSTNAME=localhost` for the default loopback-only install. Set
`GPH_BIND_IP` to the hub host's approved private IPv4 address (for example
`192.168.1.50`) only after explicit owner approval for private LAN access, and
set `GPH_TLS_HOSTNAME` to the DNS name or private IPv4 workstations will use.
`GPH_TLS_HOSTNAME` is separate from `GPH_BIND_IP` and is read only when local
TLS material is first generated: changing it later does not reissue existing
certificates; deliberately replace or regenerate that material (or mount an
owner certificate) to change the name.

**Existing LAN installations — migrate before recreation:** older revisions
published port 8443 on every host interface. Before recreating an existing LAN
installation that must remain reachable from workstations, set `GPH_BIND_IP` in
`.env` to its already-approved private IPv4 address, keep its existing
`GPH_TLS_HOSTNAME`, and persist its existing project name as
`COMPOSE_PROJECT_NAME` if it differs from the checkout directory name. Without
those persisted settings the recreated container binds loopback only or targets
a new project. If the installation is only used on the hub host, leave the
loopback default.

A hub set up before the product was renamed must keep its old project name
(often `giljoai-agent-password-hub`). A new project name makes Docker create
new empty volumes, and the hub then looks empty. Agents connected under an
older MCP server name keep working; that name is only a label in the client.

**Automatic backup (optional, off by default):** ask the owner if the hub must save an
encrypted backup each night, and to which folder. Prefer a folder on a different machine.
The folder must be separate from the vault data and the key file. On Linux it must belong
to user id 10001. A network share must be connected on the host before the container
starts. Changes to folders, mounts and owners need the owner's approval. Then add
`GPH_BACKUP_HOST_DIR` with the full path to `.env`. Follow
[docs/quickstart.md](docs/quickstart.md#automatic-backup). Tell the owner to keep the
password and the recovery key outside the hub and outside that folder.

From the verified install folder, define the durable invocation once and keep this
shell for install, bootstrap, restart and cleanup. Keep `project` matching
`COMPOSE_PROJECT_NAME` in `.env`, and reuse the existing project name when
migrating:

```bash
ctx=default  # replace with the verified local context; prefix docker with sudo if needed
project="giljo-agent-password-hub"   # must match COMPOSE_PROJECT_NAME in .env; reuse existing name when migrating
dc=(docker --context "$ctx" compose --env-file "$PWD/.env" -p "$project" -f "$PWD/docker-compose.yml")
"${dc[@]}" config
```

Windows PowerShell equivalent (use the verified context and project):

```powershell
$ctx = 'desktop-linux'
$project = 'giljo-agent-password-hub'
$dc = @('--context', $ctx, 'compose', '--env-file', (Join-Path $PWD '.env'),
        '-p', $project, '-f', (Join-Path $PWD 'docker-compose.yml'))
docker @dc config
if ($LASTEXITCODE) { throw 'Compose configuration failed' }
```

Use `docker @dc` for each Compose invocation below in PowerShell. Check
`$LASTEXITCODE` after every external program. Write `.env` as UTF-8 without
BOM. On all platforms stop on unexpected errors. Never print resolved
configuration to chat. Reject conflicting environment overrides.

Inspect `"${dc[@]}" config` before starting. Require `name` to match the
persisted `COMPOSE_PROJECT_NAME`, `host_ip` to be `127.0.0.1` (default) or the
exact approved private IPv4 address, secure MCP, the expected
`GPH_TLS_HOSTNAME`, fresh or expected project/volume/network names, volumes
mounted at `/data` and `/keyfile`, and the expected image. At `/backup`, require the
approved host folder as a `bind` mount if the owner chose one; otherwise the empty
`gph-backup` volume and an empty `GPH_BACKUP_HOST_DIR`. Stop if a wildcard or
public host IP appears, or if the project or volumes overlap another
installation. Check for the fixed container name, previous project volumes,
the image tag and port conflicts using local metadata only. Never replace an
existing installation. On resume reuse only the exact resources you created.

**Prefer the matching prebuilt image.** For a CI download, verify the
trusted run's checksum for `candidate-SHA256SUMS`, then verify every file
before loading. Use the project's official release page or a successful CI run
for the revision the owner selected. Confirm the download source with the owner;
do not assume a particular repository host, organization, or private server.
Do not use an earlier artifact
from the same branch. Compare `sha256sum candidate-SHA256SUMS` with the
build log, then run `sha256sum -c candidate-SHA256SUMS` (macOS: `shasum -a 256`;
PowerShell: `Get-FileHash -Algorithm SHA256` for the manifest and each listed file).
Match `BUILD.txt` to the approved commit and platform. Load
the exact archive with `docker --context "$ctx" load -i "$archive"` only if
its tag is unused. Check the loaded image ID against the recorded ID on a
compatible engine. Persist the verified tag as `GPH_IMAGE` in `.env`, resolve
Compose again and require that exact image. Never build or pull on this path.
For a source-only checkout, include the build and dependency downloads in the
initial plan. Run `"${dc[@]}" build hub` only with that approval and a fresh
tag. Never silently substitute a different build after a failed check. Then:

```bash
"${dc[@]}" up -d --no-build --pull never
"${dc[@]}" port hub 8443
ca_file="$PWD/giljo-aph-ca.crt"
[ ! -e "$ca_file" ] || { echo "Refusing to overwrite existing CA file: $ca_file" >&2; exit 1; }
for attempt in $(seq 1 30); do
  "${dc[@]}" cp hub:/data/tls/ca.crt "$ca_file" 2>/dev/null && break
  sleep 1
done
[ -s "$ca_file" ] || { echo "CA was not generated; stop" >&2; exit 1; }
```

Confirm `port hub 8443` returns `127.0.0.1:8443` for the default install or the
exact approved private IPv4 with port `8443`. Verify `/healthz` over trusted
HTTPS at the endpoint workstations will use (for a default loopback install,
`https://127.0.0.1:8443/healthz` with `--cacert ./giljo-aph-ca.crt`).
Expect `{"status":"ok","locked":true}`. Keep the context, project, files,
`.env`, CA and exact origin together. Never expose the hub publicly or disable
TLS verification.

Obtain the CA fingerprint independently from the identified new container:
`"${dc[@]}" exec -T hub /opt/venv/bin/python -c 'import ssl,hashlib,pathlib; print(hashlib.sha256(ssl.PEM_cert_to_DER_cert(pathlib.Path("/data/tls/ca.crt").read_text())).hexdigest())'`.
Run `python3 scripts/setup_station.py verify --origin <https-origin-with-port> --ca <copy> --sha256 <fingerprint>`.
Use absolute paths. Verify browser trust on the **browser's station** before
private sign-in. Prefer a dedicated browser trust store. With explicit
approval, apply the matching [OS trust steps](docs/quickstart.md#3-trust-the-ca-once-per-station-and-remove-it-with-identity-checks)
yourself. Check for name collisions, read back the exact fingerprint and
verify HTTPS in the intended browser without ignoring warnings. Never assume
browser trust also covers an independent client service.

On Linux, Chromium may still reject an OS-trusted CA. For Chromium using
NSS, check the active browser's documented database location as the login
user. New releases use `$XDG_DATA_HOME/pki/nssdb` (default
`~/.local/share/pki/nssdb`); older installations may use `~/.pki/nssdb`.
Never guess between profiles, initialize a replacement database or inspect
unapproved profiles. Install `libnss3-tools` on Ubuntu or `nss-tools` on
Fedora if needed. With approval for that trust store, run:

```text
python3 scripts/setup_station.py trust-nss --database ABSOLUTE_NSS_DIRECTORY --origin HTTPS_ORIGIN --ca ABSOLUTE_CA --sha256 VERIFIED_FINGERPRINT
```

Record that exact database for removal. Reopen the browser when safe and
verify `/help` without bypasses. For other browsers, use the documented
trust store for the detected release. If the browser runs elsewhere, report
its check as pending until tested on that station.

## 4. Private first run (owner only)

Open a separate private local terminal for the owner when supported, with the
exact invocation ready. Never capture its input, output, history of secrets
or screen. If unavailable, give one shell-quoted command for a private TTY,
using the same context, project and files that started the instance. Never
execute the printed command as the agent. The owner privately enters and
confirms their password, types `YES`, saves the recovery key offline and types
`STORED`. Never observe or request their input.

Print the command using the `dc` array from section 3:

```bash
printf '%q ' "${dc[@]}" exec hub /opt/venv/bin/python -m password_hub.bootstrap
```

For example, with Docker context `default`, checkout
`/home/owner/giljo-agent-password-hub`, and project
`giljo-agent-password-hub`, the printed owner-only command is:

```bash
docker --context default compose --env-file /home/owner/giljo-agent-password-hub/.env -p giljo-agent-password-hub -f /home/owner/giljo-agent-password-hub/docker-compose.yml exec hub /opt/venv/bin/python -m password_hub.bootstrap
```

Wait for confirmation and verify unlocked health. Do not restart the hub
simply to test a client: a restart signs out every browser and, by default,
leaves the vault locked until the owner signs in privately. Never run bootstrap or restart against an existing hub.

## 5. Client, automatic install report and cleanup

Identify the actual client, version, launch method and OS, including when
connecting to an existing hub. Use the current harness unless the owner
specified another. Reuse the approved plan:

- exact approved configuration scope (project file or global file/profile)
  including its path;
- exact unique server name/namespace (the template name `giljo_aph`
  is an example only);
- exact endpoint including scheme, host, port and `/mcp` path;
- TLS identity (hostname or private IP) and verified CA for that endpoint.

Bind verification and use to those values. Fail closed before tools when they
are missing, ambiguous, untrusted, shadowed, mismatched or failed (including a
global decoy, or an approved project config that is missing or fails TLS);
stop and report instead of trying another file, profile or server name. Never
fall back to another namespace/file/profile, redirect or rewrite a
deposit/fetch URL, or write or deposit to a test entry, fixture or test hub.
Keep full configuration and sensitive results out of chat.

On an existing hub, obtain the approved CA and independent fingerprint through
the owner's trusted channel. Verify them before contact; install only
client prerequisites. Check browser trust separately as in section 3.

**Check command-line trust for every harness, including existing hubs.**
Run this yourself in the shell that will use one-time links, before private
token entry and again after the normal harness restart. Install curl and
the platform CA package if missing. On Windows use the native `curl.exe`;
WSL, remote hosts and containers have their own trust stores. Substitute the
approved HTTPS origin including port without `/mcp`, absolute CA path and
independently verified fingerprint:

```text
python3 scripts/setup_station.py check-curl --origin HTTPS_ORIGIN --ca ABSOLUTE_CA --sha256 VERIFIED_FINGERPRINT
```

The helper verifies the identity first, then calls only `/healthz` with
curl's default trust. Browser and Node trust alone cannot prove this.
If curl rejects the issuer, check `curl --version` for the TLS backend.
With explicit approval, add only the verified CA to the store used by that
binary, following [the OS steps](docs/quickstart.md#3-trust-the-ca-once-per-station-and-remove-it-with-identity-checks).
Prefer current-user trust where supported. Check for collisions, verify the
installed fingerprint, record the exact change for removal and repeat the
check. Never overwrite other roots, set a global `CURL_CA_BUNDLE`, disable
TLS, or count a temporary export or `--cacert` as success. Resolve any proxy
or custom curl configuration conflicts for the approved host with the owner.
If trust cannot be established, stop and report incomplete before pairing.
Never exercise a one-time link to test connectivity.

**First, ask for the setup prompt.** Give the verified hub address and say:

> Sign in privately. Go to **Connected tools** and click **Connect a tool**.
> Choose the tool you're working in, click **Copy setup prompt**, and
> paste the setup prompt here. Leave that panel open. Don't create a token yet.

Pause here. Do not skip ahead to token creation or pairing. If the owner
already pasted the matching setup prompt, continue from it without asking
again. Keep the approved target and use the installed client's documentation.

1. Check for duplicate normalized names, reused credential references or
   overrides in the approved scope. Never inspect unapproved profiles. If the
   effective mapping cannot be verified, stop. Prepare the change in memory.
2. Prepare persistent trust and private storage for the process that runs
   MCP. Once the checks pass and the private input is ready, say:

   > Return to the **Connect a tool** panel. Click **Create agent token**
   > directly below **Copy setup prompt**. Review access, click **Create token**,
   > then **Copy token**. Paste it only in the private input, never in chat.

   The chosen harness is already selected. If the panel was closed, reopen
   **Connected tools → Connect a tool**, choose the same tool and continue
   without copying the setup prompt again. Empty vaults need no entries or
   extra permissions. Keep all
   private screens, tokens, logs and raw configuration out of agent tools.
   Never put the raw token in config, arguments, source or chat. If exposed,
   stop and have the owner stop that tool (**Stop this tool**) and connect it
   again privately.
3. Merge only the approved server after both trust and storage are ready.
   Preserve unrelated settings and comments. Arrange a normal restart in
   the approved window. Before interrupting the installer, save a secret-free
   resume point with the exact target, scope, changes and pending check.
   Resume in the same location. Never interrupt unrelated sessions.

**OpenCode V2:**

- Config is watched. Adding a live entry too early can cause a certificate
  error during version negotiation. `--standalone` still inherits enabled
  servers. Use the normal shared service; no stdio adapter or TLS bypass.
  Check `opencode service status` and `opencode service get env NODE_EXTRA_CA_CERTS`
  only. Preserve existing trust. If a conflicting setting exists, stop before
  pairing. Never dump service settings or resolved headers.
- With a generated CA and no existing credential binding, install Python 3.10+
  if needed and prepare this command in an independent private terminal as
  the harness user, substituting the approved values. Origin excludes `/mcp`.
  Run only once the service interruption is safe and approved:

  ```text
  python3 scripts/setup_station.py pair-opencode --name NAME --origin HTTPS_ORIGIN --ca ABSOLUTE_CA --sha256 VERIFIED_FINGERPRINT
  ```

  Before creating a token, check that `~/.gph-NAME` is unused and outside
  any repository or shared/synced directory. The helper verifies HTTPS and
  asks consent before storing a token unencrypted
  outside the repo (readable by the login account and administrators). It
  saves the public CA alongside it, persists `NODE_EXTRA_CA_CERTS` for the
  service, explicitly stops and starts it, and checks service status.
  This verifies startup only. If interrupted after storage, preserve the
  files. Check the setting and service status before resuming. Never read the
  token. If a secret manager already provides a per-hub environment variable
  at service startup, use its `{env:VARIABLE}` reference instead and configure
  any missing service trust with `opencode service set env NODE_EXTRA_CA_CERTS ABSOLUTE_CA`
  followed by `opencode service stop`, `opencode service start` and
  `opencode service status` outside the affected session.
- Only then merge under `mcp.servers` in the approved `opencode.json(c)`.
  Use `type: remote`, the exact HTTPS URL ending in `/mcp`, `oauth: false`
  and `headers.Authorization` set to `Bearer {file:~/.gph-NAME/token}`
  for the helper path. Replace NAME with the exact approved name. Do not
  enable a second server. Confirm the normal client picks up the change.
  From the approved workspace run `python3 /absolute/path/to/scripts/setup_station.py check-opencode --name NAME`.
  This retries discovery in the current location because `opencode mcp list`
  can briefly report no servers at startup. Never retry against another hub.
  If you see `unable to verify the first certificate`, verify hostname and
  CA again. A saved path alone doesn't prove the live service loaded it.
  When safe and approved, explicitly stop then start the service outside
  the session and repeat verification. Don't repeat pairing or issue a new token.

**Acceptance for every harness:** After a normal restart without temporary
exports, repeat `check-curl` in the harness shell. Confirm the approved server
connects (`check-opencode` in the approved workspace for OpenCode; use
`opencode mcp list` or `/mcps` for diagnostics). Both checks must pass.
You run the native metadata search through that server. In
OpenCode Code Mode discover the `search` tool in that exact namespace and
invoke its returned signature via `execute`. No experimental API or special
launch is required. If the installer session is the client, resume it after
the normal restart and do the check there. For a
new empty vault use a fresh random query; require a successful tool response
with `{"results":[]}`. This proves authentication only. If an approved fixture
exists, require that match; a missed fixture is failed verification. Never
create a test entry. A locked vault, tool error inside HTTP 200, curl success alone,
tool listings or other-server results cannot pass. Fix within the plan and
retest. If restart or native checks are unavailable, report skipped and
**incomplete**, never ready.

**Automatic secret-free report:** before ending the install, the agent
automatically prints a concise report (the owner does not have to ask for it)
covering:

For an existing hub, do not inspect Docker, containers, volumes or host files;
limit this report to the confirmed client-side information already known
(endpoint, TLS trust scope, client config location, verification and skips).

- actual paths: verified checkout/source root, saved `.env` path, CA file or
  scoped profile path, and backup path if created;
- Compose project name and Docker context;
- volumes: actual project-prefixed names for `gph-data` and `gph-keyfile`, with
  their `/data` and `/keyfile` mounts, and at `/backup` the backup folder on the host or
  the unused `gph-backup` volume;
- endpoint: exact owner-confirmed HTTPS origin (loopback default or approved
  private IPv4) and port;
- trust scope: scoped client profile/CA file versus per-OS trust store, with CA
  subject and fingerprint;
- client config location: approved scope and file path plus the exact unique
  server entry name only;
- lifecycle and safe uninstall commands using the same context, project and
  files: start (`up -d --no-build --pull never`), stop (`stop`), restart (`restart`), logs, health check,
  `down` (keeps volumes), and destructive removal only as an opt-in
  owner-approved step;
- verification results: health, browser, curl and client TLS, normal restart,
  named connection and native search (found, empty, failed or skipped);
- skips: everything not run or not verified.

Never include passwords, recovery keys, agent tokens, cookies, vault contents,
the TLS private key, full configuration or sensitive results in the report or
chat. Mark unknown details as unverified.

**Cleanup:** Never uninstall or remove volumes during setup. For client
removal, first have the owner choose **Stop this tool** on its page under
**Connected tools**, remove only its approved MCP
entry, and check for other users of the CA. Only unset service trust if the
setting still matches the exact helper path, it was added by this install
and no other connection depends on it. With removal approval, remove the
corresponding private token and CA files. Never display their contents.
If the owner
later requests removal, use the safe uninstall and opt-in destructive gate in
[docs/quickstart.md](docs/quickstart.md#9-safe-uninstall-and-opt-in-destructive-cleanup),
and remove CA trust with the scoped cleanup or identity-checked per-OS commands
in [docs/quickstart.md](docs/quickstart.md#scoped-cleanup-vs-per-os-ca-removal).
Keep backups and recovery material private.
