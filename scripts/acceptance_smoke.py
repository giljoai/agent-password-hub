#!/usr/bin/env python3
"""Synthetic acceptance smoke for the packaged Giljo Agent Password HUB.

Runs the full app in-process against a throwaway directory, asserts zero outbound
socket connections during startup/idle/edit/search/fetch, canary absence from
list/search/activity/log/backup/at-rest files, one-time fetch link semantics,
rotation/revocation, cold restart with the opt-in key file, recovery, and
backup/restore with failed restore leaving data intact.

All values are synthetic. Exit 0 only when every check passes.
"""

from __future__ import annotations

import json
import logging
import os
import socket
import sys
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from fastapi.testclient import TestClient  # noqa: E402

from password_hub.app import create_full_app, create_full_app_from_env  # noqa: E402
from password_hub.errors import BackupError, HubError  # noqa: E402
from password_hub.hub_state import AppConfig  # noqa: E402
from password_hub.vault import Vault  # noqa: E402

PASSWORD = "synthetic owner password 42"
NEW_PASSWORD = "synthetic recovered password 43"
CANARY = "SYNTH_ACCEPTANCE_CANARY_9f8e7d6c5b4a"
ROTATED = "SYNTH_ACCEPTANCE_ROTATED_001122334455"
CSRF = "X-CSRF-Token"
RESULTS: list[dict[str, object]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append({"check": name, "ok": bool(ok), "detail": detail})
    if not ok:
        raise AssertionError(f"{name}: {detail}")


def make_app(db_path: Path, key_file: Path | None = None) -> tuple[object, TestClient]:
    config = AppConfig(
        db_path=db_path,
        secure_cookies=False,
        key_file_path=key_file,
        login_per_ip_per_minute=0,
    )
    app = create_full_app(config=config)
    return app, TestClient(app, client=("127.0.0.1", 55000))


def restart() -> TestClient:
    """Start again the way the container does, from the environment."""
    return TestClient(create_full_app_from_env(), client=("127.0.0.1", 55000))


def headers(csrf: str) -> dict[str, str]:
    return {CSRF: csrf}


class LogCapture(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.lines: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.lines.append(self.format(record))


def main() -> int:
    outbound: list[str] = []
    real_connect = socket.socket.connect

    def guarded_connect(self: socket.socket, address: object) -> None:
        text = repr(address)
        outbound.append(text)
        raise AssertionError(f"unexpected outbound connection attempt: {text}")

    socket.socket.connect = guarded_connect  # type: ignore[assignment]
    log_capture = LogCapture()
    logging.getLogger().addHandler(log_capture)
    logging.getLogger().setLevel(logging.DEBUG)

    tmp_ctx = tempfile.TemporaryDirectory(prefix="gph-acceptance-")
    tmp = Path(tmp_ctx.name)
    db_path = tmp / "vault.db"
    key_file = tmp / "vault.key"
    try:
        # Cold start with no database: app starts locked, no outbound traffic.
        app, client = make_app(db_path, key_file)
        check("startup_locked_empty", client.get("/api/v1/auth/status").json()["locked"] is True)
        check("startup_no_outbound", outbound == [], str(outbound))

        # Loopback-only setup: remote client is refused.
        remote = TestClient(app, client=("10.20.30.40", 40000))
        denied = remote.post(
            "/api/v1/bootstrap",
            json={"password": PASSWORD, "confirm_recovery_key_stored": True},
        )
        check(
            "setup_loopback_only",
            denied.status_code == 403 and denied.json()["error"]["code"] == "FORBIDDEN",
        )
        remote.close()

        boot = client.post(
            "/api/v1/bootstrap",
            json={"password": PASSWORD, "confirm_recovery_key_stored": True},
        )
        check("bootstrap_loopback", boot.status_code == 201, boot.text)
        recovery_key = boot.json()["recovery_key"]
        login = client.post("/api/v1/auth/unlock", json={"password": PASSWORD})
        check("owner_login", login.status_code == 200, login.text)
        csrf = login.json()["csrf_token"]

        # Create a fetch-enabled entry and a bounded agent token.
        created = client.post(
            "/api/v1/entries",
            headers=headers(csrf),
            json={
                "name": "Synthetic Acceptance API",
                "entry_type": "api_key_or_token",
                "aliases": ["synth api"],
                "description": "Synthetic acceptance entry",
                "usage_notes": "Synthetic only",
                "allowed_modes": ["hub", "fetch"],
                "fields": [
                    {"label": "service", "kind": "plain", "value": "Synthetic API"},
                    {"label": "base_url", "kind": "plain", "value": "https://api.example.test"},
                    {
                        "label": "token",
                        "kind": "secret",
                        "value": CANARY,
                        "description": "synthetic",
                    },
                ],
            },
        )
        check("entry_create", created.status_code == 201, created.text)
        entry = created.json()["entry"]
        entry_id = entry["id"]

        token_resp = client.post(
            "/api/v1/tokens",
            headers=headers(csrf),
            json={"name": "Acceptance synthetic token", "entry_limit": [entry_id]},
        )
        check("token_create", token_resp.status_code == 201, token_resp.text)
        raw_token = token_resp.json()["raw_token"]
        token_id = token_resp.json()["token"]["id"]
        check("token_raw_once", raw_token not in client.get("/api/v1/tokens").text)

        # List/search/detail/activity must never contain the canary.
        listing = client.get("/api/v1/entries").text
        detail = client.get(f"/api/v1/entries/{entry_id}").text
        vault = app.state.hub.vault
        hits = vault.agent_search(raw_token, "synthetic", source_address="10.0.0.5")
        agent_detail = vault.agent_get_entry(raw_token, entry_id, source_address="10.0.0.5")
        search_text = str([h.plain_metadata() for h in hits])
        check(
            "canary_absent_lists_search_detail",
            CANARY not in listing + detail + search_text + str(agent_detail.plain_metadata()),
        )

        # Unlock a fetch link and exercise wrong address, one-time use, expiry.
        hub = app.state.hub
        link = hub.fetch_links.issue(
            entry_id=entry_id,
            field_label="token",
            token_id=token_id,
            source_ip="10.0.0.5",
            lifetime_seconds=60,
        )
        same_ip = TestClient(app, client=("10.0.0.5", 50000))
        wrong_ip = TestClient(app, client=("10.0.0.9", 50000))
        wrong_resp = wrong_ip.get(link.path)
        check(
            "fetch_wrong_address_refused",
            wrong_resp.status_code == 410 and wrong_resp.text == "",
        )
        first = same_ip.get(link.path)
        check(
            "fetch_once_returns_canary",
            first.status_code == 200 and first.text == CANARY,
            first.text,
        )
        second = same_ip.get(link.path)
        check("fetch_reuse_refused", second.status_code == 410)

        expiring = hub.fetch_links.issue(
            entry_id=entry_id,
            field_label="token",
            token_id=token_id,
            source_ip="10.0.0.5",
            lifetime_seconds=15,
        )
        original_clock = hub.fetch_links._clock
        hub.fetch_links._clock = lambda: datetime.now(UTC) + timedelta(seconds=120)
        expired = same_ip.get(expiring.path)
        hub.fetch_links._clock = original_clock
        check("fetch_expiry_refused", expired.status_code == 410)
        same_ip.close()
        wrong_ip.close()

        # Rotate secret and verify reveal/list/activity/log canary absence.
        rotated = client.patch(
            f"/api/v1/entries/{entry_id}",
            headers=headers(csrf),
            json={
                "expected_revision": entry["revision"],
                "fields": [{"label": "token", "value": ROTATED}],
            },
        )
        check("secret_rotation", rotated.status_code == 200, rotated.text)
        revealed = client.post(
            f"/api/v1/entries/{entry_id}/reveal",
            headers=headers(csrf),
            json={"field": "token"},
        )
        check(
            "reveal_rotated_value",
            revealed.status_code == 200 and revealed.json()["value"] == ROTATED,
            revealed.text,
        )

        # Revoke token: agent calls stop working.
        revoked = client.post(f"/api/v1/tokens/{token_id}/revoke", headers=headers(csrf))
        check("token_revoke", revoked.status_code == 200, revoked.text)
        try:
            vault.agent_search(raw_token, "synthetic", source_address="10.0.0.5")
            token_blocked = False
        except HubError as exc:
            token_blocked = "TOKEN_INVALID" in exc.code or "revoked" in exc.message.lower()
        check("revoked_token_rejected", token_blocked)

        activity_text = client.get("/api/v1/activity", params={"limit": 200}).text
        check(
            "canary_absent_activity",
            CANARY not in activity_text and ROTATED not in activity_text,
        )
        check(
            "fetch_activity_recorded",
            '"link_refused"' in activity_text and '"link_redeemed"' in activity_text,
        )
        check("idle_edit_search_fetch_no_outbound", outbound == [], str(outbound))

        # Backup: encrypted, canary absent, failed restore leaves data intact.
        backup_resp = client.get("/api/v1/backup")
        check("backup_download", backup_resp.status_code == 200, backup_resp.text[:200])
        backup = backup_resp.content
        check(
            "canary_absent_backup",
            CANARY.encode() not in backup
            and ROTATED.encode() not in backup
            and raw_token.encode() not in backup,
        )

        healthy = tmp / "healthy.db"
        hv, _ = Vault.create(healthy, "healthy-pw")
        hv.create_entry(name="HealthyOnly", entry_type="other", fields=[])
        hv.lock()
        snap = healthy.read_bytes()
        try:
            Vault.restore_backup(backup, healthy, password="wrong-password")
            failed_restore_raised = False
        except BackupError:
            failed_restore_raised = True
        check("failed_restore_intact", failed_restore_raised and healthy.read_bytes() == snap)

        # Successful restore via API to the live vault path, then unlock.
        # The owner API requires explicit confirm="1" before replacing an
        # existing vault; the failed-restore check above stays a direct
        # library call so a refused restore never touches live data.
        restored = client.post(
            "/api/v1/backup/restore",
            headers=headers(csrf),
            files={"file": ("synth.gphbackup", backup, "application/octet-stream")},
            data={"password": PASSWORD, "confirm": "1"},
        )
        check(
            "backup_restore_api",
            restored.status_code == 200 and restored.json().get("locked") is True,
            restored.text[:300],
        )
        relogin = client.post("/api/v1/auth/unlock", json={"password": PASSWORD})
        check("restore_unlock", relogin.status_code == 200, relogin.text)
        csrf = relogin.json()["csrf_token"]
        restored_entries = client.get("/api/v1/entries").json()["entries"]
        check("restored_entry_present", any(e["id"] == entry_id for e in restored_entries))

        # Enable the opt-in key file. A cold restart opens the vault for agents only.
        enabled = client.patch(
            "/api/v1/settings",
            headers=headers(csrf),
            json={"key_file_enabled": True, "key_file_path": str(key_file)},
        )
        check("keyfile_enable", enabled.status_code == 200 and key_file.exists(), enabled.text)
        agent_token = client.post(
            "/api/v1/tokens",
            headers=headers(csrf),
            json={"name": "restart-agent", "entry_scope": "all_active"},
        ).json()["raw_token"]
        check("keyfile_mode_0600", (key_file.stat().st_mode & 0o777) == 0o600)
        db_bytes = db_path.read_bytes()
        check(
            "at_rest_canary_absent",
            CANARY.encode() not in db_bytes and ROTATED.encode() not in db_bytes,
        )
        client.close()

        os.environ.update(
            GPH_DB_PATH=str(db_path), GPH_KEY_FILE_PATH=str(key_file), GPH_SECURE_COOKIES="0"
        )
        os.environ.pop("GPH_INSECURE_MCP", None)

        # An unsafe key file leaves the hub running and locked.
        key_file.chmod(0o644)
        client2 = restart()
        status2 = client2.get("/api/v1/auth/status").json()
        check("cold_restart_locked", status2["locked"] is True)
        health2 = client2.get("/healthz").json()
        check("cold_restart_health_locked", health2.get("locked") is True)
        locked_entries = client2.get("/api/v1/entries")
        check(
            "locked_api_refuses_data",
            locked_entries.status_code in (401, 423)
            and CANARY not in locked_entries.text
            and ROTATED not in locked_entries.text,
            locked_entries.text[:200],
        )
        client2.close()
        key_file.chmod(0o600)

        client2 = restart()
        check("keyfile_opens_at_start", client2.get("/healthz").json().get("locked") is False)
        search_vault = client2.app.state.hub.vault  # type: ignore[attr-defined]
        hits = search_vault.agent_search(agent_token, "synthetic", source_address="smoke")
        check("agent_search_after_restart", entry_id in [hit.id for hit in hits])
        client2.cookies.update(client.cookies)
        old_cookie = client2.get("/api/v1/entries")
        check("old_cookie_refused_after_restart", old_cookie.status_code == 401, old_cookie.text)
        website = client2.get("/entries", follow_redirects=False)
        check(
            "website_asks_for_password",
            website.status_code == 303 and website.headers["location"] == "/sign-in",
        )
        for route in ("/api/v1/auth/unlock-keyfile", "/sign-in/keyfile"):
            refused = client2.post(route)
            check(
                f"no_keyfile_sign_in:{route}",
                refused.status_code == 404 and "set-cookie" not in refused.headers,
                refused.text,
            )
        login2 = client2.post("/api/v1/auth/unlock", json={"password": PASSWORD})
        check("owner_password_after_restart", login2.status_code == 200, login2.text)
        locked2 = client2.post(
            "/api/v1/auth/lock", headers=headers(login2.json()["csrf_token"])
        )
        check(
            "manual_lock_holds",
            locked2.status_code == 200 and client2.get("/healthz").json()["locked"] is True,
        )

        # Recovery rotates password + recovery key, ends session and locks.
        recovered = client2.post(
            "/api/v1/auth/recover",
            json={"recovery_key": recovery_key, "new_password": NEW_PASSWORD},
        )
        check(
            "recovery",
            recovered.status_code == 200 and recovered.json().get("locked") is True,
            recovered.text,
        )
        new_recovery = recovered.json()["recovery_key"]
        check("recovery_key_rotated", new_recovery and new_recovery != recovery_key)
        old_login = client2.post("/api/v1/auth/unlock", json={"password": PASSWORD})
        check("old_password_rejected", old_login.status_code == 401, old_login.text)
        new_login = client2.post("/api/v1/auth/unlock", json={"password": NEW_PASSWORD})
        check("recovered_password_unlock", new_login.status_code == 200, new_login.text)
        client2.close()

        log_text = "\n".join(log_capture.lines)
        check(
            "canary_absent_logs",
            CANARY not in log_text and ROTATED not in log_text and raw_token not in log_text
            and agent_token not in log_text,
        )
        check("key_absent_logs", key_file.read_text() not in log_text)
        check("total_no_outbound", outbound == [], str(outbound))
        return 0
    finally:
        socket.socket.connect = real_connect  # type: ignore[assignment]
        logging.getLogger().removeHandler(log_capture)
        tmp_ctx.cleanup()


if __name__ == "__main__":
    try:
        code = main()
    except AssertionError as exc:
        code = 1
        print(json.dumps({"ok": False, "error": str(exc), "checks": RESULTS}, indent=2))
    else:
        print(json.dumps({"ok": code == 0, "checks": RESULTS}, indent=2))
    sys.exit(code)
