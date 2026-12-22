# Giljo Agent Password HUB — single-container quickstart

Giljo Agent Password HUB is a **free, open-source utility** (MIT): a
single-owner, self-hosted credential service for private LANs.
Keep the running hub on your own computer or private LAN.
All example names, hosts, passwords and tokens below are synthetic.

Security limit (state this every time): the hub prevents **accidental disclosure**
of credentials in chats, transcripts and logs. It does **not** protect against a
malicious agent with shell access on a workstation, a compromised endpoint, or
anyone who can read the data volume or key file. A one-time fetch link is itself a
short-lived credential; expiry does not recall a value already fetched. If the owner
password and recovery key are both lost, the data cannot be recovered.

## Packaging contents

One Linux container for Docker. Container startup and acceptance checks passed
on Linux and Windows Docker Desktop. Windows default curl still fails certificate
revocation checking, so agent-assisted Windows installation is not fully verified.
A separate native Docker Engine installation inside WSL has not been exercised.
See [observed compatibility](architecture.md#observed-compatibility).

- `Dockerfile` — two-stage build with a digest-pinned base and the runtime
  constraints in `packaging/constraints.txt`; final
  image runs as uid/gid 10001, has no compiler, linker or build toolchain, and bundles
  `src/password_hub` including templates, static CSS/JS, migrations and
  entry-type data, plus Jinja2. `/app/LICENSE`, `/app/NOTICES.txt` (third-party
  notices/licence texts generated at build) and `/app/SHA256SUMS` are in the image.
- `docker-compose.yml` — one service, `gph-data` volume at `/data` for the
  encrypted database and generated TLS material, separate `gph-keyfile` volume at
  `/keyfile` for the opt-in startup key file. The `gph-backup` volume at `/backup` stays
  empty and unused unless you choose a folder for the
  [automatic backup](#automatic-backup). Only port `8443` (HTTPS) is exposed;
  it publishes on `127.0.0.1:8443` by default.
- `packaging/entrypoint.sh` — validates the environment and optional TLS files,
  warns about an unsafe key file, calls `password_hub.tls.ensure_tls`, then starts HTTPS uvicorn with access logging
  disabled (so one-time fetch tokens in `/t/<token>` URLs never land in logs).
- `scripts/acceptance_smoke.py` — synthetic canary acceptance script.
- `docs/quickstart.md` — this guide.

No external fonts, scripts, CDNs, runtime accounts, email, system cron, identity provider
or phone-home. Startup, idle, edits, searches and fetch redemption make **zero**
hub-initiated outbound connections; outbound traffic happens only on explicit
owner/agent `call_api`, `ssh_run` or Test-connection actions to stored hosts.

## 1. Install and start (new installation)

Before running Docker, choose whether to **create a new hub or connect to an
existing hub**. For an existing hub, confirm its address and TLS identity,
then skip to [client setup](#4-create-entries-tokens-and-mcp-config-entries).
Do not start, restart, bootstrap or replace it.

For a new hub, choose **this computer only** or **private LAN**. If you're
installing inside a VM, “this computer only” means inside that VM.

The agent checks Linux, Windows or macOS and installs missing prerequisites
including Docker Engine and Compose v2 on the new hub host. It configures
trust and verifies a search through the usual client after restart. The
station helper uses Python 3.10+ with no third-party packages. Each harness
gets one MCP entry.

New installations bind loopback only by default: Docker publishes
`127.0.0.1:8443`, reachable only from the hub host. To allow workstations on
the private LAN to connect, the owner must explicitly approve the hub host's
private IPv4 address and set `GPH_BIND_IP` to that address (an RFC 1918 private
address, for example `192.168.1.50`); never use a wildcard or public address.
`GPH_BIND_IP` (the host interface Docker binds) and `GPH_TLS_HOSTNAME` (the
certificate identity — the DNS name or private IPv4 workstations use) are
separate settings. Changing one does not change the other.

Persist the explicit project and both settings in `.env` beside
`docker-compose.yml` so recreation, restarts and upgrades keep them — including
in a fresh shell. Keep this file settings-only — never put passwords, keys or
tokens in it — and preserve unrelated entries if it already exists. For
example, for a loopback-only install:

```dotenv
# .env beside docker-compose.yml — settings only, never secrets
COMPOSE_PROJECT_NAME=giljo-agent-password-hub
GPH_BIND_IP=127.0.0.1
GPH_TLS_HOSTNAME=localhost
```

Use `localhost` for the loopback-only default. For an approved private LAN
binding, replace `127.0.0.1` with the hub host's approved private IPv4 address
and set `GPH_TLS_HOSTNAME` to the DNS name or private IPv4 workstations use.
**Existing LAN installations upgrading to this version:** older revisions
published port 8443 on every host interface. Before recreating an existing LAN
installation that must stay reachable over the LAN, set `GPH_BIND_IP` in `.env`
to its already-approved private IPv4 address, keep its `GPH_TLS_HOSTNAME`, and
persist `COMPOSE_PROJECT_NAME` as the existing project name if it differs from
the checkout directory name; confirm `config` shows that host IP and project,
then recreate. Without that persisted setting the recreated container binds
loopback only or targets a new project.

A hub set up before the product was renamed must keep its old project name
(often `giljoai-agent-password-hub`). A new project name makes Docker create
new empty volumes, and the hub then looks empty. Agents connected under an
older MCP server name keep working; that name is only a label in the client.

For a prebuilt download, follow INSTALL_WITH_AI.md to verify and load the
image, persist its tag as `GPH_IMAGE` and skip the build. Source example:

```bash
cd /path/to/giljo-agent-password-hub
docker compose --env-file .env -f docker-compose.yml config
docker compose --env-file .env -f docker-compose.yml build
docker compose --env-file .env -f docker-compose.yml up -d --no-build --pull never
docker compose --env-file .env -f docker-compose.yml logs hub
```

Check the resolved `config` before starting: `name` must match the persisted
`COMPOSE_PROJECT_NAME`, `host_ip` must be `127.0.0.1` or the exact approved
private IPv4 address, the project and volume names must not overlap another
installation, and the expected TLS hostname and mounts must be present. Stop if
a wildcard or public address appears. Building needs approval for dependency
downloads.

Set `GPH_TLS_HOSTNAME` to the DNS name or IP address workstations will use. On first start with
no owner certificate, `ensure_tls` generates a local CA and server certificate under
`/data/tls` (`ca.crt`, `server.crt`, `server.key` mode 0600). Generated server
certificates include `localhost`, `GPH_TLS_HOSTNAME` (as a DNS name or IP SAN),
`127.0.0.1` and `::1`. `GPH_TLS_HOSTNAME` is read only when that local material
is first generated: changing it later does not reissue existing certificates.
To change the certificate name, deliberately replace or regenerate the TLS
material (or mount an owner-supplied certificate). To serve a different LAN IP
or your own PKI, mount a certificate/key pair read-only and set
`GPH_TLS_CERT_PATH` / `GPH_TLS_KEY_PATH` (for example `/tls/hub.crt` and
`/tls/hub.key`) at compose start. The container refuses `GPH_SECURE_COOKIES=0`
and invalid/mismatched TLS material.

A new container starts **locked** (`HUB_LOCKED` in the API). `GET /healthz`
returns `{"status":"ok","locked":true}`. When an agent runs the install, it ends
automatically with the secret-free report described in
[INSTALL_WITH_AI.md](../INSTALL_WITH_AI.md#5-client-automatic-install-report-and-cleanup).

## 2. First run (owner only, private terminal)

First-run setup is loopback-only at the API level: the bootstrap CLI talks to
the loopback HTTPS bootstrap API inside the intended container. The owner runs
it in a private, unrecorded interactive terminal on the hub host. The agent
pauses, never runs this command, never watches or records the typing, and
never handles the password or recovery key. Use the same Docker context,
Compose project, files and `.env` used to start that container.

For a new installation from the verified checkout root, the standalone command
is:

```bash
docker compose --env-file .env -f docker-compose.yml exec hub /opt/venv/bin/python -m password_hub.bootstrap
```

Never execute the printed command as an agent. The owner types the password
twice and confirms with `YES` before anything is written. The CLI shows the
recovery key once; the owner stores it offline and types `STORED`. The CLI
verifies the loopback HTTPS certificate. If you supplied a certificate, use its
CA via `GPH_TLS_CA_PATH` rather than disabling verification. See the
agent-assisted workflow in
[INSTALL_WITH_AI.md](../INSTALL_WITH_AI.md#4-private-first-run-owner-only).

## 3. Trust the CA once per station, and remove it with identity checks

Download the local CA from **Settings → Certificate → Download local CA certificate**
(`/settings/ca-certificate`, serves `/data/tls/ca.crt`) after signing in, or copy it
out without overwriting an existing CA file from another installation:

```bash
ca_file="$PWD/giljo-aph-ca.crt"
[ ! -e "$ca_file" ] || { echo "Refusing to overwrite existing CA file: $ca_file" >&2; exit 1; }
docker compose --env-file .env -f docker-compose.yml cp hub:/data/tls/ca.crt "$ca_file"
```

Inspect the CA subject and SHA-256 fingerprint before trusting it, and compare
them with the CA on the hub (`/data/tls/ca.crt`); skip installation if it is
already trusted:

```bash
openssl x509 -in giljo-aph-ca.crt -noout -subject -fingerprint -sha256
```

Check browser, harness and command-line trust separately. Before token
creation and after a normal restart, the agent runs this in its usual shell:

```text
python3 scripts/setup_station.py check-curl --origin HTTPS_ORIGIN --ca ABSOLUTE_CA --sha256 VERIFIED_FINGERPRINT
```

Use the exact HTTPS origin with port and no path. The helper checks the
fingerprint and TLS identity, then checks `/healthz` with curl's default
trust. Install curl if missing. Check the TLS backend with `curl --version`
(`curl.exe --version` on Windows). For missing trust, use the matching store
below with explicit approval, confirm the fingerprint and retest. WSL needs
its own check. Preserve existing certificates and settings. Stop on name
conflicts. Don't replace the system bundle or set a global `CURL_CA_BUNDLE`.

Trust it once per client station where required:

- **Linux (Debian/Ubuntu):**
  `sudo cp -n giljo-aph-ca.crt /usr/local/share/ca-certificates/giljo-aph.crt && sudo update-ca-certificates`
- **Linux (Fedora/RHEL):**
  `sudo cp -n giljo-aph-ca.crt /etc/pki/ca-trust/source/anchors/giljo-aph.crt && sudo update-ca-trust`
- **Linux Chromium/NSS-based clients (if needed):** use the agent's
  `trust-nss` step in INSTALL_WITH_AI.md. Record the actual `nssdb` path.
  New Chromium may use `~/.local/share/pki/nssdb`, older profiles `~/.pki/nssdb`.
- **Windows (current user or administrator prompt):**
  `certutil -user -addstore Root giljo-aph-ca.crt` (current user; omit `-user` for the machine store, or import into
  **Trusted Root Certification Authorities** with `certlm.msc` for all users)
- **macOS:**
  `sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain giljo-aph-ca.crt`

Then open the exact confirmed HTTPS endpoint (for a default loopback install,
`https://127.0.0.1:8443/`) and sign in with the owner password.
`GPH_SECURE_COOKIES=1` is enforced so session cookies are `HttpOnly; Secure; SameSite=Lax`.

### Scoped cleanup vs per-OS CA removal

For client-scoped trust, use a dedicated browser or harness profile or a CA
file (for example `curl --cacert ./giljo-aph-ca.crt`). Remove only
the dedicated profile or file after confirming it is no longer needed.

For a permanent installation, remove only the hub's verified CA. First re-check
the subject and fingerprint against the saved `giljo-aph-ca.crt`
(or the hub's `/data/tls/ca.crt`), then use the matching removal command. Do
not remove unrelated roots, wildcard entries or whole trust stores.

Hubs set up before the product was renamed may use older names: the file
`giljoai-password-hub.crt` in the same Linux folders, or the browser nickname
`GiljoAI Password Hub Local CA`. Use the old name in the commands below and
still match the fingerprint first. macOS and Windows removal uses the
certificate hash, so the name does not matter.

- **Linux (Debian/Ubuntu):** first confirm the installed file matches the saved
  CA, then delete only that file:
  ```bash
  openssl x509 -in /usr/local/share/ca-certificates/giljo-aph.crt -noout -subject -fingerprint -sha256
  openssl x509 -in giljo-aph-ca.crt -noout -subject -fingerprint -sha256
  ```
  ```bash
  sudo rm -f /usr/local/share/ca-certificates/giljo-aph.crt
  sudo update-ca-certificates
  ```
- **Linux (Fedora/RHEL):** first confirm the installed file matches the saved CA,
  then delete only that file:
  ```bash
  openssl x509 -in /etc/pki/ca-trust/source/anchors/giljo-aph.crt -noout -subject -fingerprint -sha256
  openssl x509 -in giljo-aph-ca.crt -noout -subject -fingerprint -sha256
  ```
  ```bash
  sudo rm -f /etc/pki/ca-trust/source/anchors/giljo-aph.crt
  sudo update-ca-trust extract
  ```
- **Linux Chromium/NSS-based clients:** confirm the entry, then delete only that
  nickname:
  ```bash
  certutil -d "sql:${nssdb:?approved database required}" -L -n "Giljo Agent Password HUB Local CA"
  ```
  ```bash
  certutil -d "sql:${nssdb:?approved database required}" -D -n "Giljo Agent Password HUB Local CA"
  ```
- **macOS:** verify the saved CA's SHA-1 hash, then delete by that hash, not by
  name:
  ```bash
  openssl x509 -in giljo-aph-ca.crt -noout -fingerprint -sha1
  ```
  ```bash
  hash=$(openssl x509 -in giljo-aph-ca.crt -noout -fingerprint -sha1 | sed 's/^.*=//; s/://g')
  sudo security delete-certificate -Z "$hash" /Library/Keychains/System.keychain
  ```
- **Windows (PowerShell):** read the saved CA's thumbprint and confirm the
  installed entry. Choose only the store you changed:
  ```powershell
  $ca = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new("giljo-aph-ca.crt")
  $ca.Thumbprint
  certutil -user -store Root $ca.Thumbprint
  certutil -store Root $ca.Thumbprint
  ```
  Current user only:
  ```powershell
  $ca = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new("giljo-aph-ca.crt")
  certutil -user -delstore Root $ca.Thumbprint
  ```
  Machine store only (elevated PowerShell):
  ```powershell
  $ca = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new("giljo-aph-ca.crt")
  certutil -delstore Root $ca.Thumbprint
  ```

## 4. Create entries, tokens and MCP config entries

Open **Connected tools → Connect a tool** and choose the tool you're
working in. Click **Copy setup prompt**, paste the prompt into your agent's
chat and leave the panel open. When your agent asks, return to the same
panel and click **Create agent token** directly below **Copy setup prompt**.
Review the selected access, click **Create token**, then **Copy token**.
Paste the token only in the private input your agent prepared. Never paste it
in chat. See the [owner walkthrough](owner-walkthrough.md) for permissions.

The setup prompt carries the placeholder
`https://<owner-confirmed-host>:<port>/mcp`. Plan the change in memory, then create the
token privately on Connected tools and enter it privately. Bind verification and
use to the owner's exact approved configuration scope (project or global
file/profile), exact unique server name/namespace (the template name
`giljo_aph` is an example only), endpoint including port and `/mcp`
path, TLS identity and verified CA. Fail closed before tools when missing,
ambiguous, untrusted, shadowed, mismatched or failed; never fall back to a
global decoy or another namespace, redirect a deposit/fetch URL, or write or
deposit to a test. Keep full configuration and sensitive results out of chat.

### OpenCode V2

Plan the change in memory. OpenCode V2 watches `opencode.json(c)` for live
changes under `mcp.servers`. Confirm the exact approved configuration scope
(project or global), unique server name/namespace (the template name is an
example only), HTTPS endpoint including port and `/mcp`, TLS identity and
verified CA. Preserve unrelated settings. Do not add a stdio adapter.
If a project config is missing or fails TLS, never fall back to a global
decoy or another namespace. Fail closed before tools on missing, ambiguous,
untrusted, shadowed, mismatched or failed settings. Never redirect a
deposit/fetch URL or write or deposit to a test entry.

`--standalone` gives a fresh process, not a clean profile: enabled global
servers still connect. Before private entry, check the approved profile
for reused credentials, a duplicate normalized name or an override. Never
inspect unapproved profiles. Stop if the mapping cannot be verified.

The agent uses the OpenCode setup prompt from Connected tools or Help. It
checks for existing service trust and prepares `scripts/setup_station.py
pair-opencode` from the verified download in an independent private
terminal. Save active work first. With your consent, the helper saves the
token unencrypted outside the repository, readable by your account and
administrators. It sets `NODE_EXTRA_CA_CERTS` to the verified public CA and
explicitly stops and starts the shared service, then checks its status.
Only then does the agent merge the approved
server with `Bearer {file:~/.gph-NAME/token}` using the actual
server name for NAME. An existing secret manager can supply a persistent
per-hub variable instead. Never put a raw token in configuration, command
arguments or chat. If exposed, stop that tool and connect it again privately.
No TLS bypass.

After a normal restart, your agent runs `check-curl` and `check-opencode`
from the approved workspace, then runs a native metadata search through the
approved server. Use `opencode mcp list` or `/mcps` for diagnostics.
For `unable to verify the first certificate`, recheck the CA and hostname.
When safe and approved, run `opencode service stop` then `opencode service start`
in an independent terminal and repeat the checks. A saved CA path alone
doesn't prove the live service picked it up. On an empty vault,
require an authenticated empty result. For a known entry, a missed fixture
is failed verification. Keep full configuration and sensitive results out
of chat. curl checks, tool listings alone and other-server success do not
count. Report unavailable checks as skipped and setup as incomplete.

**Stop this tool**, on the tool's page under **Connected tools**, immediately
rejects its token on every `/mcp` call. A token can also end by itself after 30 or
90 days. Choose this when you create it, or later on the tool's page under **Its end
date**. If an agent says that its token has ended, choose a new end date there; the
agent keeps the same token. Supported MCP protocol versions and tool schemas are in [docs/mcp.md](mcp.md).

## 5. Import an existing folder

Mount an import folder read-only by adding to a local compose override:

```yaml
services:
  hub:
    volumes:
      - /srv/import-synthetic:/import:ro
```

Then open **Import**, enter `/import` as the mounted read-only directory (or upload
files), choose **Preview import** and review the redacted proposals. Nothing is
written until you confirm. Source files are never modified or deleted; `.bak` files
and `_retired` directories become retired material, never new active entries.

## 6. Locked start or automatic opening (trade-off)

Every restart signs out all browsers. The website always asks for the owner
password again. You choose what happens to agents:

- **Default: locked.** After a restart, agents wait until the owner signs in.
  This is the safer choice. It needs no key material on disk beyond the encrypted
  database and its keyring file.
- **Opt-in: automatic opening.** The hub opens the vault by itself each time it
  starts, so agents with a valid token can work without a sign-in.

To turn it on, sign in and open **Settings → Start of the hub**. Tick
**Open the vault by itself when the hub starts** and save. The hub writes the key
file, which holds the raw database key, with mode 0600.

- **Path.** At startup the hub reads only `GPH_KEY_FILE_PATH`. Compose sets it to
  `/keyfile/hub.key` on the separate `gph-keyfile` volume. You can save another
  path in Settings, but a restart does not use it. Settings warns you about this.
- **Trade-off.** Anyone who gets both the key file and the vault data can open the
  vault. Keep the key file away from the data volume and the backups. Never put
  keys, the database, real certificates or secrets into images, layers, logs or
  build args.
- **Lock.** **Lock** works at once, but a restart opens the vault again while this
  is on. To keep it closed after a restart, turn this off and save first.
- **Problems.** If the key file is missing, does not fit, is a link, belongs to
  another user or does not have mode 0600, the hub still runs and the vault stays
  locked. The hub log and, after you sign in, the Settings page say why. If the hub
  stopped while you changed this setting, Settings shows where a key file can still
  be. Save again to finish the change. A hard stop can also leave a temporary copy of
  the key in the key-file folder, with a name that starts with `.tmp-`. The hub removes
  it when the vault opens again or when you save the startup settings.
- **Network folder.** The hub reads the key file before it starts. If its folder is on a
  share that does not answer, the hub starts only when the share answers again.
- **Developer mode.** The hub never opens the vault by itself while
  `GPH_INSECURE_MCP` is on.

## 7. Backup and restore

Manual backup: sign in, open **Settings → Backup → Download encrypted
backup** (fresh re-authentication may be requested). The downloaded
`giljo-aph-backup.gphbackup` is encrypted and contains no plaintext secrets.
Store it offline; anyone with the backup plus the owner password or recovery key can
restore it. There is no external backup service.

### Automatic backup

The hub can save an encrypted backup each night to a folder on the host. It is off
until you choose a folder. The files have the same format as a download.

1. Make a separate folder. It must not be, contain or lie inside the folder of the
   vault data or of the key file. On Linux it must belong to the container user, with
   user id 10001:

   ```bash
   sudo install -d -o 10001 -g 10001 -m 0700 /srv/aph-backups
   ```

   For a folder on a different machine, first connect the network share on the host.
   For a Windows (SMB) share, use the mount options
   `uid=10001,gid=10001,file_mode=0600,dir_mode=0700`. For NFS, the folder on the server
   must belong to user id 10001. With Docker Desktop, use a folder that Docker Desktop may
   share, such as `C:/Users/owner/APH-Backups`.
2. Add the full path of the folder to `.env`. A name without a slash, such as `backups`,
   is not a path, and Compose refuses it. Spaces are fine. Apart from a Windows drive
   letter, the path must not contain a colon.

   ```dotenv
   GPH_BACKUP_HOST_DIR=/srv/aph-backups
   ```

3. Check the result of `config`: the entry with `target: /backup` must have `type: bind`
   and your folder as `source`. Then create the container again and sign in. The first
   backup follows at once.

   ```bash
   docker compose --env-file .env -f docker-compose.yml config
   docker compose --env-file .env -f docker-compose.yml up -d --no-build --pull never
   ```

4. Open **Settings → Backup**. It must show a last good automatic backup.
   Check that the file is in the folder that you expect.

**Connect a network share before the container starts**, also after a restart of the
host. Otherwise the container sees the empty local folder behind it. If that happens,
connect the share and restart the hub.

How it works:

- **Time.** A backup is due each day at 02:00 UTC. If the hub was off or locked then, it
  makes the backup soon after the vault opens again. A new owner password or recovery key
  also makes a new backup due. After a failure, the hub tries again every hour. **Back up
  now** makes one at any time. If that one fails, the hub also tries again every hour.
- **Check.** The hub writes a temporary file, reads it back, opens it with the key of the
  vault and compares it. Only then does it count as good.
- **What stays.** The hub keeps the newest backup of each of the last 14 backup days. A
  day is a date in UTC, and days without a backup do not count. After a good backup, the
  hub deletes its other files. So **Back up now** costs only the older files of the same
  day. The hub never deletes files that it did not make, and it deletes nothing after a
  failure.
- **Newest file.** The newest backup has the latest date in its name. If the clock of the
  hub was wrong once, a name can show a future date. Delete that file yourself, because its
  content is older than its name.
- **Marker file.** The hub puts a small text file whose name ends in `-folder.txt` in the
  folder. If this file is missing or different, the hub saves nothing, because the share
  is probably disconnected. If you moved to a new folder on purpose, choose **Back up
  now** and confirm the folder. The new folder starts without a last good backup.
- **Warning.** Every page shows a warning when the last good backup is older than 48
  hours. Settings shows the reason.
- **Password.** Each file opens with the owner password or the recovery key that was
  valid when the hub made it. Keep both outside the hub and outside the backup folder.
  The hub never writes them, or the key file, to that folder. A new password does not
  protect you from somebody who has the old password and one old backup file: together
  they also open every newer backup. If somebody else may have both, change the stored
  credentials themselves at their services.
- **Restore.** Use the same restore as for a download, below. After it, the hub saves no
  backup until you check the folder, confirm it in Settings and choose **Back up now**.
  It then has a new id and starts its own backups. It never deletes the files from before the restore, so delete
  those yourself when you no longer need them. For a test restore, use a hub without
  `GPH_BACKUP_HOST_DIR`. If you copy the whole data volume instead, the copy has the same
  id: then never let both hubs use the same folder.

To turn it off, remove `GPH_BACKUP_HOST_DIR` and create the container again. The files
stay in the folder.

Restore: **Settings → Backup → Restore backup**, choose the backup file, enter the
backup's owner password or recovery key, confirm, and select **Restore backup**. The
vault locks and all sessions end; sign in again. A wrong key, corrupt file or
interrupted swap leaves existing data untouched. To restore on a clean host with no
database, use the loopback-only restore path or bootstrap then use the UI. For a
backup file above 64 MiB, use the [restore command](api-contract.md#backup-and-restore).

### A restore that did not finish

If a restore stops halfway, the hub repairs it at the next start. If it cannot, the
hub still runs, but the vault stays locked. The log and the sign-in page say that an
earlier restore did not finish. Your password is not the problem. Until this is
solved, the hub refuses sign-in, recovery, first-run setup and restore at this path.
It keeps every file.

1. Stop the hub.
2. Keep every file beside the vault, also the ones whose names start with
   `.restore-`. Make a copy of the whole folder in a safe place.
3. If the disk was full or the folder was not writable, correct that and start the
   hub again. It tries the repair at each start.
4. If you have a backup, restore it to a new, empty folder with the
   [restore command](api-contract.md#backup-and-restore), or on a new hub. Do not use
   the old folder.
5. Without a backup, work only in the copy. The files that start with
   `.restore-backup-` are the vault from before the restore: the large one is the
   database, the small one holds its keys. In the copy, remove
   `vault.db.restore.json`, rename the large file to `vault.db` and the small one to
   `vault.db.keyring.json`, and open the copy with the old password. If one of the two
   files is missing, stop there and keep everything. Rename both files before you start a
   hub on the copy: without `vault.db.restore.json`, a start deletes the files that are still
   named `.restore-`.

After a restore that was stopped and repaired, the hub deletes its own old `.restore-` files
at the next start. It deletes nothing while a restore runs or is unfinished.

### The disk of the vault data is full

Sign-in, every change and the agents get an error that says so. Each change in the vault is
saved completely or not at all. If one page saves several things, such as Settings, some of
them can be saved already, so check the result when there is space again. A browser that is already signed in can still read all pages and press **Lock**, and each page
shows a warning. Make free space on that disk. A restart is not necessary.

### Key data without its database

If `vault.db` is missing but `vault.db.keyring.json` is still there, the hub does not
offer first-run setup. A new vault would destroy the keys of the earlier one. The log
and the sign-in page say so. Stop the hub, then do one of these:

- Put the database file back.
- Restore a backup with the [restore command](api-contract.md#backup-and-restore) and
  `--replace`. It replaces the key data with the keys from the backup. First keep a copy
  of the key data: if you find the database later, you need it.
- For a new, empty vault, move `vault.db.keyring.json` to a safe place. Never delete
  the only copy.

A backup includes the automatic opening setting, but not the key file. After a
restore, check that setting in Settings. If it is on and the key file fits, the
next restart opens the vault. If the backup is from before you turned automatic
opening on, Settings says it is off, but the key file can still be there. Turn
automatic opening on and then off again to delete it.

## 8. Offline upgrade and rollback

**First make and verify an encrypted backup.** Do this before the new version
starts. An upgrade can change the database schema when the vault first opens.
If a key file that fits is at the startup path, that happens at start, before
the owner signs in, even when automatic opening is off.

The image contains no auto-update or phone-home mechanism. In the running
hub, use the Upgrade and Rollback instructions at `/help#maintenance-prompts`.
Keep the previous image and the verified backup. Verify the new
image archive checksum before loading it and rehearse migration and restore
on synthetic data. Only after the owner approves switching the intended
instance, use its resolved Compose configuration with the approved image
tag and disable builds and pulls. Rollback may need the pre-upgrade backup
if the newer image changed the schema; changes written since the backup are
not part of that restore.

If the key file was already on in an earlier version, the hub now opens the vault
by itself at start, and the sign-in page has no key-file button. To keep the old
locked start, turn the key file off in Settings before you upgrade.

Before you roll back to a version from before this change, turn automatic opening
off and save. Those versions offer **Unlock with key file** on the sign-in page,
which lets anyone who can reach the hub sign in while the key file exists.
Versions without end dates for agent tokens ignore them, so a token that has ended works
there again. Stop such tools first.

## 9. Safe uninstall and opt-in destructive cleanup

The default stop/uninstall keeps the encrypted database, TLS material and
opt-in key file in their named volumes:

```bash
docker compose --env-file .env -f docker-compose.yml down
```

This removes only the container and network for that project. Remove the image
only if no other installation uses it:
`docker image rm giljo-agent-password-hub:1.0.0rc3`. Remove the hub's verified
CA from each station with the matching scoped or per-OS command in
[section 3](#scoped-cleanup-vs-per-os-ca-removal), and keep downloaded backups,
the recovery key and deployment files private.

**Opt-in destructive cleanup (explicit owner approval required):** deleting the
volumes destroys the encrypted database and key file irreversibly. Download and
verify a backup first. Only after the owner explicitly confirms discarding this
installation's data, re-check the exact project and volume names, then run with
the same context, project and files:

```bash
docker compose --env-file .env -f docker-compose.yml down -v
# or, for the resolved project name:
docker volume rm <project>_gph-data <project>_gph-keyfile <project>_gph-backup
```

This does not delete the files in a backup folder on the host.

Never use this destructive cleanup during installation.

## 10. Verification and acceptance evidence

Repository gates:

```bash
.venv/bin/ruff check .
.venv/bin/mypy src tests
.venv/bin/pytest --cov=password_hub
.venv/bin/python scripts/acceptance_smoke.py
```

`scripts/acceptance_smoke.py` uses synthetic values only and asserts: zero
hub-initiated outbound connections at startup/idle/edit/search/fetch, loopback-only
setup, canary absence from list/search/detail/activity/logs/backup/at-rest files,
one-time fetch link (wrong address refused, single use, expiry refused), secret
rotation and token revocation, restart with an unsafe key file (stays locked) and
with a valid one (agent search works, the website still asks for the password),
recovery key/password rotation, and backup/restore with failed restore leaving data
intact.

Container smoke (when Docker is available):

```bash
docker build -t giljo-agent-password-hub:1.0.0rc3 .
docker run -d --name gph-smoke -p 127.0.0.1:18443:8443 \
  -v gph-smoke-data:/data -v gph-smoke-key:/keyfile \
  giljo-agent-password-hub:1.0.0rc3
# wait for startup, then check locked health over verified TLS:
docker cp gph-smoke:/data/tls/ca.crt ./gph-ca.crt
curl --cacert ./gph-ca.crt https://127.0.0.1:18443/healthz
```

See [observed compatibility](architecture.md#observed-compatibility) for the
exact platform and client results, including the Windows curl limitation and
the clients and installation workflows that have not been exercised.

## 11. Licence, notices and artifact checksums

- Licence: [LICENSE](../LICENSE) (MIT, Copyright (c) 2026 GiljoAI).
- Notices: `/app/NOTICES.txt` is generated from the installed Python packages.
  [Third-party native notices](../packaging/THIRD_PARTY_NOTICES.md) also ship
  at `/app/THIRD_PARTY_NOTICES.md`. Third-party components retain their
  respective licences.
- In-image checksums: verify the image's listed notices and entrypoint with
  `docker run --rm --network none --entrypoint sha256sum <image> -c /app/SHA256SUMS`.
- Local candidate set: `giljo-agent-password-hub-1.0.0rc3-source.tar.gz`,
  `giljo-agent-password-hub-1.0.0rc3-local-candidate-docker-archive.tar`,
  and `candidate-SHA256SUMS`. Verify in the directory holding all three
  before extracting or loading:

```bash
sha256sum -c candidate-SHA256SUMS
```

See [docs/architecture.md](architecture.md) for the architecture, trust
boundaries and observed compatibility, [docs/owner-walkthrough.md](owner-walkthrough.md) for
the full owner website walkthrough, [docs/api-contract.md](api-contract.md) for the owner API,
[docs/mcp.md](mcp.md) for MCP schemas and protocol versions, and
[docs/operations.md](operations.md) for `call_api`/`ssh_run` limits.
