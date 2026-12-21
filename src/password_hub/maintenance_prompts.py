"""Fixed maintenance workflow prompt catalog for the owner's agent harnesses.

Six copyable prompts — backup, recovery, restart, upgrade, rollback and
migration — written like the harness catalog in :mod:`password_hub.setup_prompts`:
every prompt is a literal string built only from fixed deployment names that
ship in this repository (compose files, service and container names, volume
names, the private owner CLI entry points). A prompt never interpolates entry
names, token values, hosts, ports, request data or any secret material, so a
hostile entry or a forged request can never steer what the owner pastes into an
agent harness, and copying a prompt can never leak a credential.

Where a secret is needed (owner password, backup password, recovery key) the
prompt tells the agent where the OWNER enters it privately and stops. The
prompts are instructions for the owner's agent, not a script the agent may
execute against the live hub: rehearsal belongs on the isolated test install
and every service stop, replacement or restart step waits for the owner's
explicit approval.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class MaintenancePrompt:
    """One copyable maintenance workflow prompt."""

    name: str
    prompt: str


_GROUND_RULES = """Ground rules for every step of this workflow:

- The owner enters passwords and recovery keys in the private owner website
  or a private interactive terminal outside the agent's recording. Never ask
  for them in chat, and never put one in a command argument, URL, log or prompt.
- Use the confirmed hub host or its console. Keep HTTPS certificate
  verification enabled and check the hostname against the trusted certificate.
- Health checks read metadata only: docker compose ps, docker compose logs,
  and the hub's /healthz endpoint. Never open the vault database, the key file
  or a TLS private key to diagnose anything.
- Verify the resolved Compose project, service, mounts and target first.
  Rehearse with the separate volumes and loopback binding in compose.test.yml.
  Stop for explicit owner approval before changing deployment settings,
  stopping or starting a service, or replacing existing files. Keep volumes.
- A backup contains encrypted vault data and key envelopes. TLS material,
  the separate unlock key file and deployment configuration are separate.
  Handle those with the owner."""


_PRIVATE_CLI = """For container installs use the exact local image in an offline
one-off container, with no published ports and entrypoint /opt/venv/bin/python.
Mount the backup read-only and, for recovery, mount only the intended target
directory writable. For rehearsal this must be a new scratch directory. Do not
inherit the running service's volumes. Give the owner an interactive TTY outside
the agent transcript; do not pipe input or disable the TTY. In a native install
use its Python runtime."""


def _backup_prompt() -> str:
    return f"""Back up the Giljo Agent Password HUB (APH).

Goal: a fresh encrypted backup file, saved outside the hub, and privately
verified before anyone relies on it.

{_GROUND_RULES}

Steps:

1. Ask the owner which LAN install to back up and confirm the Compose project,
   hub service and data volume. Ask if automatic backup is on. If it is, the
   owner opens Settings, "Backup and restore", checks the last good automatic
   backup and the folder state, and can choose "Back up now". The newest
   .gphbackup file in the backup folder is then the file to verify in step 4.
   Never delete, rename or edit files in that folder, and never confirm a
   different folder for the owner.
2. Otherwise, create the backup from the owner website: the owner signs in, opens
   Settings, "Backup and restore", and chooses "Download encrypted backup".
   The result is one encrypted file (giljo-aph-backup.gphbackup) holding
   the vault data, schema version and key envelopes. The hub records the
   generation on its Activity page; it cannot know whether the browser saved
   the file, so confirm the file exists where the download went.
3. Copy the file to owner-chosen storage outside the hub host. Do not leave
   the only copy on the same machine as the vault.
4. Verify the saved copy: the owner runs python -m password_hub.backup_cli
   verify BACKUP. It opens with the password or recovery key that was valid
   when the backup was made. Use the saved file path for BACKUP. The CLI validates a
   temporary encrypted reconstruction without touching the selected vault.
5. Remind the owner to keep the password and the recovery key outside the hub
   and away from the backups. Report the backup timestamp from the Activity
   page, where the file is stored, and the verify result. Never print the
   password, the recovery key or any vault content.

{_PRIVATE_CLI}"""


def _recovery_prompt() -> str:
    return f"""Recover the Giljo Agent Password HUB (APH) from a backup.

Goal: prove a backup restores cleanly in isolation, and only then replace
live data with the owner's explicit approval.

{_GROUND_RULES}

Steps:

1. Ask the owner which backup file to restore and which install it belongs
   to. Wait for their confirmation before touching anything.
2. Rehearse before starting the scratch service. The owner runs
   python -m password_hub.backup_cli restore BACKUP TARGET with a new
   target database path in the scratch directory.
3. Start only the isolated service against that directory and check /healthz
   over trusted HTTPS. The owner opens the restored vault with its password
   or uses the private recovery flow to reset it. Check expected entry and
   token metadata and grants. Report the checks without vault contents.
4. Replacing live data is the owner's decision alone. Before it: create a
   fresh backup of the current state, and state plainly that a restore
   replaces ALL existing data, leaves the vault locked and ends every owner
   session. Stop for the owner's explicit approval.
5. For an accessible existing vault, the owner may use Settings → Backup and
   restore with fresh authentication and the replacement checkbox. Otherwise
   stop the correct hub service, retain the destination files, and let the
   owner run the private restore with --replace and type REPLACE. Only start
   the hub again after the restore succeeds.
6. If automatic backup is on, the hub saves nothing until the owner checks the
   backup folder, confirms it in Settings and chooses "Back up now". Never
   confirm it for the owner.
7. Check health, have the owner sign in to the restored hub privately, and make
   a fresh verified backup.

{_PRIVATE_CLI}"""


def _restart_prompt() -> str:
    return f"""Restart the Giljo Agent Password HUB (APH) safely.

Goal: a controlled restart with evidence of why, and no data loss.

{_GROUND_RULES}

Steps:

1. Ask the owner why the hub needs restarting (a configuration change, an
   unresponsive service, a host reboot) and which install is affected.
2. Gather metadata only: docker compose ps, docker compose logs hub --tail
   100, and the /healthz endpoint over verified HTTPS (it reports the service
   status and whether the vault is locked). Report this to the owner.
3. Restart with docker compose restart hub (or docker compose up -d after a
   compose file change). Never remove volumes, never recreate the data
   directory, never rebuild the database.
4. A restart signs out every browser, so the owner signs in again with the
   owner password. By default the hub starts locked and agents wait for that
   sign-in. If the owner turned on automatic opening in Settings, the hub tries
   to open the vault for agents at start. A key file never signs anyone in.
   Never read, copy or move it.
5. Confirm recovery: /healthz answers, the sign-in page loads over verified
   HTTPS, and the owner can sign in. If the hub does not come back, report
   the compose logs to the owner and stop — do not improvise repairs."""


def _upgrade_prompt() -> str:
    return f"""Upgrade the Giljo Agent Password HUB (APH) to a confirmed version.

Goal: move to the exact version the owner chose, with a verified backup and a
recorded rollback point made first.

{_GROUND_RULES}

Steps:

1. Confirm the target version with the owner and read its release notes.
   Never pull or build an image blindly, and never substitute a different tag.
2. Create and privately verify a fresh backup (the backup workflow) before
   touching the running hub. Do not start the new version before the backup is
   verified: a schema migration can run at start, before the owner signs in.
   This backup is the recovery path if the upgrade fails.
3. Retain the current image by immutable ID or digest, the exact configuration
   and the verified pre-upgrade backup. Prove the upgrade on a restored
   scratch volume before changing the LAN install.
4. Use the exact approved candidate image, show the proposed configuration
   diff and stop for approval. Do not fetch an unconfirmed image.
5. Apply the approved configuration with the same intended volume. Schema
   migration may occur when the vault first opens. That is when the owner signs
   in, or already at start if the deployment has a key file that fits the vault.
   The start signs out every browser, so the owner signs in again.
6. Verify: /healthz, sign-in, metadata-only checks, then create and privately
   verify a new backup on the upgraded version.
7. Leave the previous image tag recorded for the rollback workflow."""


def _rollback_prompt() -> str:
    return f"""Roll the Giljo Agent Password HUB (APH) back to a prior state.

Goal: return to the exact prior version or backup without destroying data.

{_GROUND_RULES}

Steps:

1. Ask the owner what to roll back (an image tag, a configuration change) and
   to which exact prior state. Never roll back by deleting data or volumes.
2. Locate the exact prior image, configuration and verified pre-upgrade
   backup. Rehearse with the old image on an isolated restore of that backup.
   Do not open a newer-schema vault with an older image.
3. Have the owner turn automatic opening off in Settings and save. Then check
   that no key file is left at the startup path, without reading it. Older
   versions with "Unlock with key file" on the sign-in page let anyone who can
   reach the hub sign in while that file exists. Stop if it is still there.
   Verify a fresh backup of the current state and keep that volume intact.
   Explain that restoring the prior backup drops all changes made after it
   and ends owner sessions. Wait for approval.
4. Stop the selected service, then switch to the approved prior image,
   configuration and verified restored volume. Start it only after checking
   the resolved volume and image: with a key file the hub can open the vault
   already at start. Verify health, have the owner sign in privately and verify
   a fresh backup."""


def _migration_prompt() -> str:
    return f"""Move the Giljo Agent Password HUB (APH) to a new host.

Goal: the same hub, same version, on a host the owner confirmed — with the
backup, certificate trust and configuration moved deliberately.

{_GROUND_RULES}

Steps:

1. Confirm the target host, exact image and deployment settings. Plan the
   certificate for the hostname workstations will use. A CA certificate alone
   cannot host TLS: have the owner securely provision the matching server
   certificate and private key, or issue a replacement and re-establish trust.
2. Rehearse an isolated restore. Coordinate a cutover window with the owner
   so entries are not changed after the final privately verified backup.
3. Transfer the encrypted backup and approved deployment configuration.
   Any TLS key or separate vault unlock key moves only through an owner
   controlled channel; it is not carried by the backup.
4. Before starting the new service, have the owner use the private restore
   CLI on the new empty target. Check the resolved configuration, then start
   only the approved target. With a key file in place the hub can open the
   vault, and migrate its schema, already at start. The owner signs in privately.
5. Check health and certificate trust from a workstation, verify expected
   entry and token metadata, and privately verify a fresh backup.
6. Have the owner approve switching clients. Keep the old installation and
   backup available as the rollback point until the owner retires them.

{_PRIVATE_CLI}"""


def _prompts() -> tuple[MaintenancePrompt, ...]:
    return (
        MaintenancePrompt(name="Backup", prompt=_backup_prompt()),
        MaintenancePrompt(name="Recovery", prompt=_recovery_prompt()),
        MaintenancePrompt(name="Restart", prompt=_restart_prompt()),
        MaintenancePrompt(name="Upgrade", prompt=_upgrade_prompt()),
        MaintenancePrompt(name="Rollback", prompt=_rollback_prompt()),
        MaintenancePrompt(name="Migration", prompt=_migration_prompt()),
    )


MAINTENANCE_PROMPTS: tuple[MaintenancePrompt, ...] = _prompts()

DEFAULT_MAINTENANCE = MAINTENANCE_PROMPTS[0].name


def maintenance_names() -> list[str]:
    """Return the workflow display names in catalog order."""
    return [prompt.name for prompt in MAINTENANCE_PROMPTS]


def get_maintenance(name: str) -> MaintenancePrompt:
    """Return the catalog entry whose name matches exactly, else the default."""
    for prompt in MAINTENANCE_PROMPTS:
        if prompt.name == name:
            return prompt
    return MAINTENANCE_PROMPTS[0]
