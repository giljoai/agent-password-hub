from __future__ import annotations

import base64
import json
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from password_hub.app import create_app
from password_hub.hub_state import AppConfig

PASSWORD = "correct horse battery staple"
CANARY = "SYNTH_CANARY_SECRET_VALUE_9f8e7d6c5b4a"
NEW_SECRET = "SYNTH_NEW_SECRET_VALUE_001122334455"
CSRF = "X-CSRF-Token"


def make_api(tmp_path: Path, **overrides: Any) -> tuple[TestClient, Any]:
    kwargs: dict[str, Any] = {
        "db_path": tmp_path / "vault.db",
        "secure_cookies": False,
        "login_per_ip_per_minute": 0,
    }
    kwargs.update(overrides)
    config = AppConfig(**kwargs)
    app = create_app(config=config)
    return TestClient(app, client=("127.0.0.1", 55000)), app


@pytest.fixture()
def api(tmp_path: Path) -> Iterator[tuple[TestClient, Any]]:
    client, app = make_api(tmp_path)
    yield client, app
    client.close()


def bootstrap(client: TestClient, password: str = PASSWORD) -> dict[str, Any]:
    response = client.post(
        "/api/v1/bootstrap",
        json={"password": password, "confirm_recovery_key_stored": True},
    )
    assert response.status_code == 201, response.text
    return dict(response.json())


def sign_in(
    client: TestClient, password: str = PASSWORD, *, already_bootstrapped: bool = True
) -> str:
    if not already_bootstrapped:
        bootstrap(client, password)
    response = client.post("/api/v1/auth/unlock", json={"password": password})
    assert response.status_code == 200, response.text
    return str(response.json()["csrf_token"])


def headers(csrf: str) -> dict[str, str]:
    return {CSRF: csrf}


def make_entry(
    client: TestClient,
    csrf: str,
    *,
    name: str = "EXAMPLE_API",
    secret: str = CANARY,
) -> dict[str, Any]:
    response = client.post(
        "/api/v1/entries",
        headers=headers(csrf),
        json={
            "name": name,
            "entry_type": "api_key_or_token",
            "aliases": ["example api primary"],
            "description": "Example API credentials",
            "usage_notes": "Use for DNS changes on example.test only",
            "fields": [
                {"label": "service", "kind": "plain", "value": "Example API"},
                {"label": "base_url", "kind": "plain", "value": "https://api.example.test"},
                {
                    "label": "token",
                    "kind": "secret",
                    "value": secret,
                    "description": "The token that says web login",
                },
            ],
        },
    )
    assert response.status_code == 201, response.text
    return dict(response.json()["entry"])


# ---- bootstrap and loopback ---------------------------------------------


def test_bootstrap_loopback_only_and_configuration(tmp_path: Path) -> None:
    client, app = make_api(tmp_path)
    assert client.get("/api/v1/bootstrap/status").json()["bootstrap_allowed"] is True

    remote = TestClient(app, client=("10.0.0.5", 40000))
    denied = remote.post(
        "/api/v1/bootstrap",
        json={"password": PASSWORD, "confirm_recovery_key_stored": True},
    )
    assert denied.status_code == 403
    assert denied.json()["error"]["code"] == "FORBIDDEN"
    assert denied.headers["cache-control"] == "no-store"
    assert remote.get("/api/v1/bootstrap/status").json()["bootstrap_allowed"] is False

    missing_confirm = client.post(
        "/api/v1/bootstrap",
        json={"password": PASSWORD, "confirm_recovery_key_stored": False},
    )
    assert missing_confirm.status_code == 400
    assert missing_confirm.json()["error"]["code"] == "VALIDATION_ERROR"

    created = bootstrap(client)
    assert created["recovery_key"]
    assert created["recovery_key_shown_once"] is True
    again = client.post(
        "/api/v1/bootstrap",
        json={"password": PASSWORD, "confirm_recovery_key_stored": True},
    )
    assert again.status_code == 409
    assert again.json()["error"]["code"] == "ALREADY_CONFIGURED"
    status = client.get("/api/v1/bootstrap/status").json()
    assert status["configured"] is True
    assert status["locked"] is False
    client.close()


def test_security_headers_and_secure_cookies_by_default(tmp_path: Path) -> None:
    client, app = make_api(tmp_path, secure_cookies=True)
    bootstrap(client)
    response = client.post("/api/v1/auth/unlock", json={"password": PASSWORD})
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"
    set_cookies = response.headers.get_list("set-cookie")
    session_cookie = next(c for c in set_cookies if c.startswith("gph_session="))
    csrf_cookie = next(c for c in set_cookies if c.startswith("gph_csrf="))
    assert "HttpOnly" in session_cookie
    assert "Secure" in session_cookie
    assert "SameSite=lax" in session_cookie
    assert "HttpOnly" not in csrf_cookie
    assert "Secure" in csrf_cookie
    client.close()


# ---- auth, CSRF, lock, idle, password change -----------------------------


def test_unlock_lock_logout_csrf_and_session_invalidation(api: tuple[TestClient, Any]) -> None:
    client, app = api
    bootstrap(client)
    assert client.get("/api/v1/entries").status_code == 401

    wrong = client.post("/api/v1/auth/unlock", json={"password": "wrong password"})
    assert wrong.status_code == 401
    assert wrong.json()["error"]["code"] == "AUTH_FAILED"

    csrf = sign_in(client)
    status = client.get("/api/v1/auth/status").json()
    assert status["authenticated"] is True
    assert status["locked"] is False

    missing_csrf = client.post(
        "/api/v1/entries",
        json={"name": "X", "entry_type": "secure_note", "fields": []},
    )
    assert missing_csrf.status_code == 403
    assert missing_csrf.json()["error"]["code"] == "CSRF_FAILED"
    wrong_csrf = client.post(
        "/api/v1/entries",
        headers=headers("not-the-token"),
        json={"name": "X", "entry_type": "secure_note", "fields": []},
    )
    assert wrong_csrf.status_code == 403
    assert wrong_csrf.json()["error"]["code"] == "CSRF_FAILED"

    # Wrong password while already unlocked still fails.
    again_wrong = client.post("/api/v1/auth/unlock", json={"password": "wrong password"})
    assert again_wrong.status_code == 401

    # Idle timeout locks the session out.
    state = app.state.hub
    base_time = datetime.now(UTC)
    state.sessions._clock = lambda: base_time + timedelta(seconds=5000)
    expired = client.get("/api/v1/entries")
    assert expired.status_code == 401
    assert expired.json()["error"]["code"] == "AUTH_FAILED"
    state.sessions._clock = lambda: datetime.now(UTC)

    csrf = sign_in(client)
    logout = client.post("/api/v1/auth/logout", headers=headers(csrf))
    assert logout.status_code == 200
    assert logout.json()["authenticated"] is False
    assert client.get("/api/v1/entries").status_code == 401

    csrf = sign_in(client)
    lock_response = client.post("/api/v1/auth/lock", headers=headers(csrf))
    assert lock_response.status_code == 200
    assert lock_response.json()["locked"] is True
    status_locked = client.get("/api/v1/auth/status").json()
    assert status_locked["locked"] is True
    assert status_locked["authenticated"] is False

    csrf = sign_in(client)
    make_entry(client, csrf)
    state.vault.lock()
    locked = client.get("/api/v1/entries")
    assert locked.status_code == 423
    assert locked.json()["error"]["code"] == "HUB_LOCKED"
    assert locked.headers["cache-control"] == "no-store"


def test_reveal_fresh_auth_gate_reauth_and_change_password(api: tuple[TestClient, Any]) -> None:
    client, app = api
    bootstrap(client)
    csrf = sign_in(client)
    entry = make_entry(client, csrf)
    entry_id = entry["id"]

    revealed = client.post(
        f"/api/v1/entries/{entry_id}/reveal",
        headers=headers(csrf),
        json={"field": "token"},
    )
    assert revealed.status_code == 200
    assert revealed.json()["value"] == CANARY

    state = app.state.hub
    base_time = datetime.now(UTC)
    state.sessions._clock = lambda: base_time + timedelta(seconds=400)
    stale = client.post(
        f"/api/v1/entries/{entry_id}/reveal",
        headers=headers(csrf),
        json={"field": "token"},
    )
    assert stale.status_code == 401
    assert stale.json()["error"]["code"] == "REAUTH_REQUIRED"
    stale_versions = client.get(f"/api/v1/entries/{entry_id}/versions")
    assert stale_versions.status_code == 401
    stale_backup = client.get("/api/v1/backup")
    assert stale_backup.status_code == 401
    stale_change = client.post(
        "/api/v1/auth/change-password",
        headers=headers(csrf),
        json={"old_password": PASSWORD, "new_password": "new password 123"},
    )
    assert stale_change.status_code == 401
    assert stale_change.json()["error"]["code"] == "REAUTH_REQUIRED"

    bad_reauth = client.post("/api/v1/auth/reauth", json={"password": "bad"})
    assert bad_reauth.status_code == 401
    good_reauth = client.post("/api/v1/auth/reauth", json={"password": PASSWORD})
    assert good_reauth.status_code == 200
    assert good_reauth.json()["reauthenticated"] is True
    state.sessions._clock = lambda: datetime.now(UTC)

    revealed = client.post(
        f"/api/v1/entries/{entry_id}/reveal",
        headers=headers(csrf),
        json={"field": "token"},
    )
    assert revealed.status_code == 200
    assert revealed.json()["value"] == CANARY

    # Version history and restore also work after fresh auth.
    updated = client.patch(
        f"/api/v1/entries/{entry_id}",
        headers=headers(csrf),
        json={
            "expected_revision": entry["revision"],
            "fields": [{"label": "token", "value": NEW_SECRET}],
        },
    )
    assert updated.status_code == 200
    assert updated.json()["entry"]["revision"] == entry["revision"] + 1
    versions = client.get(f"/api/v1/entries/{entry_id}/versions", params={"field": "token"})
    assert versions.status_code == 200
    values = [v["value"] for v in versions.json()["fields"][0]["versions"]]
    assert CANARY in values and NEW_SECRET in values
    restored = client.post(
        f"/api/v1/entries/{entry_id}/versions/restore",
        headers=headers(csrf),
        json={
            "field_label": "token",
            "version": 1,
            "expected_revision": entry["revision"] + 1,
        },
    )
    assert restored.status_code == 200

    bad_change = client.post(
        "/api/v1/auth/change-password",
        headers=headers(csrf),
        json={"old_password": "wrong", "new_password": "new password 123"},
    )
    assert bad_change.status_code == 401
    changed = client.post(
        "/api/v1/auth/change-password",
        headers=headers(csrf),
        json={"old_password": PASSWORD, "new_password": "new password 123"},
    )
    assert changed.status_code == 200
    csrf2 = client.post(
        "/api/v1/auth/logout", headers=headers(csrf)
    )
    assert csrf2.status_code == 200
    assert client.post("/api/v1/auth/unlock", json={"password": PASSWORD}).status_code == 401
    new_csrf = sign_in(client, "new password 123")
    assert new_csrf


def test_recovery_rotates_key_and_ends_sessions(api: tuple[TestClient, Any]) -> None:
    client, app = api
    created = bootstrap(client)
    old_recovery = created["recovery_key"]
    csrf = sign_in(client)
    make_entry(client, csrf)
    old_cookie = client.cookies.get("gph_session")
    assert old_cookie

    recovered = client.post(
        "/api/v1/auth/recover",
        json={"recovery_key": old_recovery, "new_password": "recovered password"},
    )
    assert recovered.status_code == 200, recovered.text
    body = recovered.json()
    assert body["recovered"] is True
    assert body["sessions_ended"] is True
    assert body["locked"] is True
    assert body["recovery_key"] and body["recovery_key"] != old_recovery

    # Old password no longer unlocks; new password does.
    assert client.post(
        "/api/v1/auth/unlock", json={"password": PASSWORD}
    ).status_code == 401
    new_csrf = sign_in(client, "recovered password")
    assert new_csrf

    # Old session cookie from before recovery is invalid via session_epoch.
    stale_client = TestClient(app, client=("127.0.0.1", 55000), cookies={"gph_session": old_cookie})
    stale = stale_client.get("/api/v1/entries")
    assert stale.status_code == 401
    assert stale.json()["error"]["code"] == "AUTH_FAILED"

    # Old recovery key is refused; the new recovery key works.
    old_refused = client.post(
        "/api/v1/auth/recover",
        json={"recovery_key": old_recovery, "new_password": "another password"},
    )
    assert old_refused.status_code == 400
    assert old_refused.json()["error"]["code"] == "RECOVERY_FAILED"
    client.close()
    stale_client.close()


# ---- entries, tokens, activity, settings ---------------------------------


def test_entries_crud_list_no_values_and_error_mapping(api: tuple[TestClient, Any]) -> None:
    client, _app = api
    bootstrap(client)
    csrf = sign_in(client)
    entry = make_entry(client, csrf)
    entry_id = entry["id"]

    listing = client.get("/api/v1/entries", params={"include_retired": "true"})
    assert listing.status_code == 200
    assert CANARY not in listing.text
    assert "https://api.example.test" not in listing.text
    assert listing.json()["entries"][0]["fields"][2]["value"] is None

    detail = client.get(f"/api/v1/entries/{entry_id}")
    assert detail.status_code == 200
    assert CANARY not in detail.text
    plain = {f["label"]: f["value"] for f in detail.json()["entry"]["fields"]}
    assert plain["base_url"] == "https://api.example.test"
    assert plain["token"] is None

    duplicate = client.post(
        "/api/v1/entries",
        headers=headers(csrf),
        json={
            "name": "example_api",
            "entry_type": "api_key_or_token",
            "fields": [
                {"label": "service", "value": "Example API"},
                {"label": "base_url", "value": "https://api.example.test"},
                {"label": "token", "value": CANARY},
            ],
        },
    )
    assert duplicate.status_code == 409
    assert duplicate.json()["error"]["code"] == "DUPLICATE_NAME"
    assert CANARY not in duplicate.text

    stale = client.patch(
        f"/api/v1/entries/{entry_id}",
        headers=headers(csrf),
        json={"expected_revision": 999, "description": "changed"},
    )
    assert stale.status_code == 409
    assert stale.json()["error"]["code"] == "CONFLICT"

    not_found = client.get("/api/v1/entries/does-not-exist")
    assert not_found.status_code == 404
    assert not_found.json()["error"]["code"] == "NOT_FOUND"

    unknown_type = client.post(
        "/api/v1/entries",
        headers=headers(csrf),
        json={"name": "Bad", "entry_type": "no_such_type", "fields": []},
    )
    assert unknown_type.status_code == 400
    assert unknown_type.json()["error"]["code"] == "UNKNOWN_TYPE"

    # Validation errors never echo submitted secret values.
    invalid = client.post(
        "/api/v1/entries",
        headers=headers(csrf),
        json={"name": "Bad", "entry_type": "api_key_or_token", "fields": CANARY},
    )
    assert invalid.status_code == 400
    assert invalid.json()["error"]["code"] == "VALIDATION_ERROR"
    assert CANARY not in invalid.text
    assert invalid.headers["cache-control"] == "no-store"

    retired = client.post(
        f"/api/v1/entries/{entry_id}/retire",
        headers=headers(csrf),
        json={"expected_revision": entry["revision"]},
    )
    assert retired.status_code == 200
    assert retired.json()["entry"]["state"] == "retired"

    types = client.get("/api/v1/entry-types")
    assert types.status_code == 200
    assert any(t["name"] == "api_key_or_token" for t in types.json()["types"])


def test_tokens_and_activity_never_leak_secrets_or_hashes(
    api: tuple[TestClient, Any],
) -> None:
    client, _app = api
    bootstrap(client)
    csrf = sign_in(client)
    entry = make_entry(client, csrf)

    created = client.post(
        "/api/v1/tokens",
        headers=headers(csrf),
        json={"name": "Claude Code on example host", "entry_limit": [entry["id"]]},
    )
    assert created.status_code == 201
    raw_token = created.json()["raw_token"]
    token_id = created.json()["token"]["id"]
    assert raw_token
    listing = client.get("/api/v1/tokens")
    assert listing.status_code == 200
    assert raw_token not in listing.text
    assert "token_hash" not in listing.text
    assert listing.json()["tokens"][0]["id"] == token_id

    revoked = client.post(f"/api/v1/tokens/{token_id}/revoke", headers=headers(csrf))
    assert revoked.status_code == 200
    assert revoked.json()["token"]["revoked_at"] is not None

    activity = client.get("/api/v1/activity", params={"limit": 100})
    assert activity.status_code == 200
    assert CANARY not in activity.text
    actions = {event["action"] for event in activity.json()["activity"]}
    assert {"entry_created", "token_created", "token_revoked"} <= actions
    bad_limit = client.get("/api/v1/activity", params={"limit": 0})
    assert bad_limit.status_code == 400


def test_settings_ranges_and_key_file_setting(tmp_path: Path) -> None:
    key_file = tmp_path / "vault.key"
    client, app = make_api(tmp_path)
    bootstrap(client)
    csrf = sign_in(client)

    settings = client.get("/api/v1/settings")
    assert settings.status_code == 200
    body = settings.json()["settings"]
    assert body["link_lifetime_seconds"] == 60
    assert body["address_binding_enabled"] is True
    assert body["link_lifetime_min_seconds"] == 15
    assert body["link_lifetime_max_seconds"] == 300
    assert "opens the vault by itself" in body["unattended_start_explanation"]
    assert "signs nobody in" in body["unattended_start_explanation"]
    assert "can open the vault" in body["key_file_explanation"]
    assert "a restart opens the vault again" in body["key_file_lock_note"]
    assert CANARY not in settings.text

    too_low = client.patch(
        "/api/v1/settings", headers=headers(csrf), json={"link_lifetime_seconds": 14}
    )
    assert too_low.status_code == 400
    too_high = client.patch(
        "/api/v1/settings", headers=headers(csrf), json={"link_lifetime_seconds": 301}
    )
    assert too_high.status_code == 400
    updated = client.patch(
        "/api/v1/settings",
        headers=headers(csrf),
        json={
            "server_instructions": "Search the hub first.",
            "link_lifetime_seconds": 120,
            "address_binding_enabled": False,
            "limits": {"fetch_per_ip_per_minute": 30},
            "key_file_enabled": True,
            "key_file_path": str(key_file),
        },
    )
    assert updated.status_code == 200, updated.text
    assert updated.json()["settings"]["link_lifetime_seconds"] == 120
    assert updated.json()["settings"]["key_file"]["enabled"] is True
    assert key_file.exists()
    # Saving a path never changes the path the hub reads at startup.
    assert app.state.config.key_file_path is None
    assert updated.json()["settings"]["key_file"]["used_at_restart"] is False

    enabled_without_path = client.patch(
        "/api/v1/settings",
        headers=headers(csrf),
        json={"key_file_enabled": True, "key_file_path": None},
    )
    # The saved path is reused.
    assert enabled_without_path.status_code == 200
    assert enabled_without_path.json()["settings"]["key_file"]["path"] == str(key_file)

    # A key file never signs anyone in, with the vault open or locked.
    assert client.post("/api/v1/auth/unlock-keyfile").status_code == 404
    assert client.post("/api/v1/auth/lock", headers=headers(csrf)).status_code == 200
    assert client.post("/api/v1/auth/unlock-keyfile").status_code == 404
    assert client.get("/api/v1/entries").status_code == 401
    assert client.get("/api/v1/auth/status").json()["locked"] is True
    client.close()


def test_enabling_a_key_file_without_any_path_is_refused(api: tuple[TestClient, Any]) -> None:
    client, _app = api
    bootstrap(client)
    csrf = sign_in(client)
    response = client.patch(
        "/api/v1/settings", headers=headers(csrf), json={"key_file_enabled": True}
    )
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "VALIDATION_ERROR"


# ---- backup and restore --------------------------------------------------


def _corrupt_payload(backup: bytes) -> bytes:
    document = json.loads(backup.decode("utf-8"))
    document["payload"] = base64.b64encode(b"not a valid ciphertext payload").decode("ascii")
    return json.dumps(document).encode("utf-8")


def test_backup_download_and_restore_with_password(
    api: tuple[TestClient, Any],
) -> None:
    client, _app = api
    bootstrap(client)
    csrf = sign_in(client)
    entry = make_entry(client, csrf)

    backup_resp = client.get("/api/v1/backup")
    assert backup_resp.status_code == 200
    assert backup_resp.headers["content-type"].startswith("application/octet-stream")
    assert backup_resp.headers["cache-control"] == "no-store"
    assert "attachment" in backup_resp.headers["content-disposition"]
    backup_bytes = backup_resp.content
    assert CANARY.encode("utf-8") not in backup_bytes

    make_entry(client, csrf, name="SECOND", secret=NEW_SECRET)
    restore = client.post(
        "/api/v1/backup/restore",
        headers=headers(csrf),
        files={"file": ("backup.gphbackup", backup_bytes, "application/octet-stream")},
        data={"password": PASSWORD, "confirm": "1"},
    )
    assert restore.status_code == 200, restore.text
    assert restore.json() == {"restored": True, "locked": True, "sessions_ended": True}
    assert client.get("/api/v1/entries").status_code == 401

    csrf = sign_in(client)
    listing = client.get("/api/v1/entries").json()["entries"]
    assert [e["name"] for e in listing] == [entry["name"]]


def test_backup_wrong_key_and_corrupt_leave_data_untouched(
    api: tuple[TestClient, Any],
) -> None:
    client, _app = api
    bootstrap(client)
    csrf = sign_in(client)
    entry = make_entry(client, csrf)
    backup_bytes = client.get("/api/v1/backup").content

    wrong_key = client.post(
        "/api/v1/backup/restore",
        headers={
            **headers(csrf),
            "X-Backup-Password": "wrong password",
            "X-Backup-Confirm": "1",
        },
        content=backup_bytes,
        files=None,
    )
    assert wrong_key.status_code == 400
    assert wrong_key.json()["error"]["code"] == "BACKUP_WRONG_KEY"

    # Existing data is intact after the refused restore.
    csrf = sign_in(client)
    preserved = client.get("/api/v1/entries").json()["entries"]
    assert [e["name"] for e in preserved] == [entry["name"]]

    corrupt = client.post(
        "/api/v1/backup/restore",
        headers={
            **headers(csrf),
            "X-Backup-Password": PASSWORD,
            "X-Backup-Confirm": "1",
        },
        content=_corrupt_payload(backup_bytes),
    )
    assert corrupt.status_code == 400
    assert corrupt.json()["error"]["code"] == "BACKUP_CORRUPT"

    csrf = sign_in(client)
    preserved = client.get("/api/v1/entries").json()["entries"]
    assert [e["name"] for e in preserved] == [entry["name"]]

    not_backup = client.post(
        "/api/v1/backup/restore",
        headers={
            **headers(csrf),
            "X-Backup-Password": PASSWORD,
            "X-Backup-Confirm": "1",
        },
        content=b"this is not a backup file",
    )
    assert not_backup.status_code == 400
    assert not_backup.json()["error"]["code"] == "BACKUP_FAILED"


def test_clean_host_restore_over_octet_stream_and_loopback_gate(tmp_path: Path) -> None:
    source_dir = tmp_path / "source"
    source_dir.mkdir()
    source_client, _ = make_api(source_dir)
    bootstrap(source_client)
    csrf = sign_in(source_client)
    make_entry(source_client, csrf)
    backup_bytes = source_client.get("/api/v1/backup").content
    source_client.close()

    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    client, app = make_api(clean_dir)
    remote = TestClient(app, client=("10.0.0.5", 40000))
    denied = remote.post(
        "/api/v1/backup/restore",
        headers={"X-Backup-Password": PASSWORD},
        content=backup_bytes,
    )
    assert denied.status_code == 403
    assert denied.json()["error"]["code"] == "FORBIDDEN"

    restored = client.post(
        "/api/v1/backup/restore",
        headers={"X-Backup-Password": PASSWORD},
        content=backup_bytes,
    )
    assert restored.status_code == 200, restored.text
    assert client.get("/api/v1/entries").status_code == 401
    csrf = sign_in(client)
    entries = client.get("/api/v1/entries").json()["entries"]
    assert entries[0]["name"] == "EXAMPLE_API"
    assert csrf
    client.close()
    remote.close()


# ---- import --------------------------------------------------------------


def test_import_propose_confirm_directory_and_redaction(
    api: tuple[TestClient, Any],
) -> None:
    client, _app = api
    bootstrap(client)
    csrf = sign_in(client)
    fixture_dir = Path(__file__).parent / "fixtures" / "import_sample"

    proposed = client.post(
        "/api/v1/import/propose",
        headers=headers(csrf),
        json={"directory": str(fixture_dir)},
    )
    assert proposed.status_code == 200, proposed.text
    body = proposed.json()
    import_id = body["import_id"]
    assert body["proposals"]
    assert "SYNTH_CANARY_API_KEY_1234567890abcdef" not in proposed.text
    assert "SYNTH_CANARY_JSON_SECRET_abcdef123456" not in proposed.text
    assert "SYNTH_CANARY_RETIRED_VALUE_xyz987654321" not in proposed.text
    redacted = body["proposals"][0]["fields"]
    assert any(field["redacted"] for field in redacted.values())

    unconfirmed = client.post(
        f"/api/v1/import/{import_id}/confirm",
        headers=headers(csrf),
        json={"confirm": False},
    )
    assert unconfirmed.status_code == 400
    assert unconfirmed.json()["error"]["code"] == "CONFIRM_REQUIRED"
    assert client.get("/api/v1/entries").json()["entries"] == []

    confirmed = client.post(
        f"/api/v1/import/{import_id}/confirm",
        headers=headers(csrf),
        json={"confirm": True},
    )
    assert confirmed.status_code == 200, confirmed.text
    result = confirmed.json()
    assert "sample.env" in result["created"] or "sample" in result["created"]
    assert result["created"]
    assert client.post(
        f"/api/v1/import/{import_id}/confirm",
        headers=headers(csrf),
        json={"confirm": True},
    ).status_code == 404

    listing = client.get("/api/v1/entries", params={"include_retired": "true"})
    assert CANARY not in listing.text
    assert "SYNTH_CANARY_API_KEY_1234567890abcdef" not in listing.text
    assert len(listing.json()["entries"]) >= 1


def test_import_propose_files_and_uploaded_multipart(
    api: tuple[TestClient, Any], tmp_path: Path
) -> None:
    client, _app = api
    bootstrap(client)
    csrf = sign_in(client)
    upload_secret = "SYNTH_CANARY_UPLOADED_1234567890abcdef"

    json_prop = client.post(
        "/api/v1/import/propose",
        headers=headers(csrf),
        json={"files": [str(Path(__file__).parent / "fixtures" / "import_sample" / "sample.env")]},
    )
    assert json_prop.status_code == 200
    assert "SYNTH_CANARY_API_KEY_1234567890abcdef" not in json_prop.text

    upload = client.post(
        "/api/v1/import/propose",
        headers=headers(csrf),
        files={"files": ("uploaded.env", f"API_KEY={upload_secret}\n".encode(), "text/plain")},
    )
    assert upload.status_code == 200, upload.text
    assert upload_secret not in upload.text
    import_id = upload.json()["import_id"]
    confirmed = client.post(
        f"/api/v1/import/{import_id}/confirm",
        headers=headers(csrf),
        json={"confirm": True},
    )
    assert confirmed.status_code == 200, confirmed.text
    assert confirmed.json()["created"]

    missing = client.post(
        "/api/v1/import/propose",
        headers=headers(csrf),
        json={"directory": str(tmp_path / "missing-dir")},
    )
    assert missing.status_code == 400
    assert missing.json()["error"]["code"] == "VALIDATION_ERROR"

    bad_body = client.post(
        "/api/v1/import/propose",
        headers=headers(csrf),
        json={"directory": "/tmp", "files": ["a"]},
    )
    assert bad_body.status_code == 400
    assert bad_body.json()["error"]["code"] == "VALIDATION_ERROR"


def test_healthz_is_available(tmp_path: Path) -> None:
    client, _app = make_api(tmp_path)
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.json()["locked"] is True
    client.close()
