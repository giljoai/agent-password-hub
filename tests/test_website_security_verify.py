"""Independent security verification for the owner management website (synthetic data only)."""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from password_hub.app import create_app
from password_hub.hub_state import AppConfig

PASSWORD = "correct horse battery staple"
PASSWORD2 = "new synthetic owner password 77"
CANARY = "SYNTH_VERIFY_CANARY_9f8e7d6c5b4a"
SUDO_CANARY = "SYNTH_VERIFY_SUDO_7c6b5a4d3e2f"
KEY_CANARY = (
    "-----BEGIN SYNTHETIC PRIVATE KEY-----\n"
    "VERIFYKEYCANARY12345\n"
    "-----END SYNTHETIC PRIVATE KEY-----"
)
CSRF = "X-CSRF-Token"


def make_client(tmp_path: Path, **overrides: Any) -> tuple[TestClient, Any]:
    kwargs: dict[str, Any] = {
        "db_path": tmp_path / "vault.db",
        "secure_cookies": False,
        "login_per_ip_per_minute": 0,
    }
    kwargs.update(overrides)
    app = create_app(config=AppConfig(**kwargs))
    return TestClient(app, client=("127.0.0.1", 55010)), app


def setup_and_sign_in(client: TestClient, password: str = PASSWORD) -> str:
    response = client.post(
        "/setup",
        data={"password": password, "confirm_recovery_key_stored": "1"},
        follow_redirects=False,
    )
    assert response.status_code == 201, response.text
    response = client.post("/sign-in", data={"password": password}, follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"] == "/entries"
    csrf = client.cookies.get("gph_csrf")
    assert csrf
    return csrf


def create_api_entry_website(client: TestClient, csrf: str, name: str = "Canary API") -> str:
    response = client.post(
        "/entries",
        data={
            "csrf_token": csrf,
            "entry_type": "api_key_or_token",
            "name": name,
            "field__api_key_or_token__service": "Synthetic",
            "field__api_key_or_token__base_url": "https://api.example.test",
            "field__api_key_or_token__token": CANARY,
            "modes": "hub",
        },
        follow_redirects=False,
    )
    assert response.status_code == 303, response.text
    match = re.search(r"/entries/([0-9a-f-]+)", response.headers["location"])
    assert match
    return match.group(1)


@pytest.fixture()
def site(tmp_path: Path) -> Iterator[tuple[TestClient, Any, str]]:
    client, app = make_client(tmp_path)
    csrf = setup_and_sign_in(client)
    yield client, app, csrf
    client.close()


def test_canary_never_appears_in_list_payload_html_urls_logs_errors_activity(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    client, app = make_client(tmp_path)
    try:
        csrf = setup_and_sign_in(client)
        entry_id = create_api_entry_website(client, csrf)

        bodies: list[str] = []
        pages = [
            "/entries",
            f"/entries/{entry_id}",
            f"/entries/{entry_id}/edit",
            "/activity",
            "/tokens",
            "/settings",
            "/import",
        ]
        for path in pages:
            response = client.get(path)
            assert response.status_code == 200, path
            bodies.append(response.text)
            assert CANARY not in response.text, path
            assert CANARY not in str(response.url)
        # Metadata-only API list payload has no value.
        listing = client.get("/api/v1/entries")
        assert listing.status_code == 200
        assert CANARY not in listing.text
        payload = json.loads(listing.text)
        for entry in payload["entries"]:
            for field in entry["fields"]:
                assert field.get("value") is None
                assert field.get("value_encoding") is None
        # Cross-check the vault view.
        assert CANARY not in str(app.state.hub.vault.list_entries())
        # Activity record and page.
        assert CANARY not in caplog.text
        activity_html = client.get("/activity").text
        assert CANARY not in activity_html
        # Local persistence: the SQLCipher DB and keyring files must not contain it raw.
        for file_path in (tmp_path).glob("**/*"):
            if file_path.is_file():
                assert CANARY.encode() not in file_path.read_bytes(), file_path
        # Error path does not echo a submitted secret.
        bad = client.post(
            "/entries",
            data={
                "csrf_token": csrf,
                "entry_type": "api_key_or_token",
                "name": "",
                "field__api_key_or_token__service": "S",
                "field__api_key_or_token__base_url": "https://api.example.test",
                "field__api_key_or_token__token": CANARY,
                "modes": "hub",
            },
        )
        assert bad.status_code == 400
        assert "Entry name is required" in bad.text
        assert CANARY not in bad.text
    finally:
        client.close()


def test_reveal_and_version_history_require_fresh_authentication(
    site: tuple[TestClient, Any, str],
) -> None:
    client, app, csrf = site
    entry_id = create_api_entry_website(client, csrf)
    state = app.state.hub
    base = datetime.now(UTC)
    state.sessions._clock = lambda: base + timedelta(seconds=400)
    try:
        reveal = client.post(
            f"/api/v1/entries/{entry_id}/reveal",
            headers={CSRF: csrf},
            json={"field": "token"},
        )
        assert reveal.status_code == 401
        assert reveal.json()["error"]["code"] == "REAUTH_REQUIRED"
        assert CANARY not in reveal.text

        versions = client.get(f"/api/v1/entries/{entry_id}/versions", params={"field": "token"})
        assert versions.status_code == 401
        assert versions.json()["error"]["code"] == "REAUTH_REQUIRED"
        assert CANARY not in versions.text

        reauth = client.post(
            "/api/v1/auth/reauth", headers={CSRF: csrf}, json={"password": PASSWORD}
        )
        assert reauth.status_code == 200, reauth.text

        reveal = client.post(
            f"/api/v1/entries/{entry_id}/reveal",
            headers={CSRF: csrf},
            json={"field": "token"},
        )
        assert reveal.status_code == 200
        assert reveal.json()["value"] == CANARY
        assert CANARY not in str(reveal.url)

        versions = client.get(f"/api/v1/entries/{entry_id}/versions", params={"field": "token"})
        assert versions.status_code == 200
        assert versions.json()["fields"][0]["field"] == "token"
    finally:
        state.sessions._clock = datetime.now


def test_csrf_enforced_on_mutating_website_forms(site: tuple[TestClient, Any, str]) -> None:
    client, app, csrf = site
    entry_id = create_api_entry_website(client, csrf, name="CSRF Protected")
    before = len(app.state.hub.vault.list_entries())
    bad_forms: list[tuple[str, dict[str, str]]] = [
        (
            "/entries",
            {
                "entry_type": "secure_note",
                "name": "Injected",
                "field__secure_note__note": "x",
                "modes": "owner_only",
            },
        ),
        (
            f"/entries/{entry_id}/edit",
            {"name": "Changed", "expected_revision": "1", "modes": "hub"},
        ),
        (f"/entries/{entry_id}/retire", {"expected_revision": "1"}),
        ("/tokens", {"name": "Injected token"}),
        ("/settings", {"server_instructions": "x", "link_lifetime_seconds": "60"}),
        ("/import/propose", {"directory": "/nonexistent"}),
    ]
    for path, data in bad_forms:
        for token_value in ["", "wrong-token"]:
            form = dict(data)
            if token_value:
                form["csrf_token"] = token_value
            response = client.post(path, data=form, follow_redirects=False)
            if token_value:
                assert response.status_code in {400, 403}, (path, response.status_code)
            else:
                assert response.status_code in {400, 403}, (path, response.status_code)
    assert len(app.state.hub.vault.list_entries()) == before
    assert app.state.hub.vault.get_entry(entry_id).name == "CSRF Protected"
    tokens = app.state.hub.vault.list_tokens()
    assert all(t.name != "Injected token" for t in tokens)

    # Lock/logout without CSRF are rejected and keep the session alive.
    assert client.post("/lock", data={}, follow_redirects=False).status_code == 403
    bad_logout = client.post("/logout", data={"csrf_token": "bad"}, follow_redirects=False)
    assert bad_logout.status_code == 403
    assert client.get("/entries", follow_redirects=False).status_code == 200

    # A token created with the matching CSRF token is accepted.
    ok = client.post("/entries", data={"csrf_token": csrf}, follow_redirects=False)
    # Missing fields are a validation error, not a CSRF error, proving CSRF passed.
    assert "CSRF check failed" not in ok.text


def test_lock_logout_and_recovery_clear_sessions_and_cookies(
    site: tuple[TestClient, Any, str],
) -> None:
    client, app, csrf = site

    # Logout clears cookies and invalidates the session server-side.
    response = client.post("/logout", data={"csrf_token": csrf}, follow_redirects=False)
    assert response.status_code == 303
    set_cookies = response.headers.get_list("set-cookie")
    assert any(c.startswith("gph_session=") and "Max-Age=0" in c for c in set_cookies)
    assert any(c.startswith("gph_csrf=") and "Max-Age=0" in c for c in set_cookies)

    # Sign back in, then lock: cookie cleared and all sessions invalidated.
    client.post("/sign-in", data={"password": PASSWORD}, follow_redirects=False)
    csrf_after_login = client.cookies.get("gph_csrf")
    assert csrf_after_login
    old_session_cookie = client.cookies.get("gph_session")
    response = client.post(
        "/lock", data={"csrf_token": csrf_after_login}, follow_redirects=False
    )
    assert response.status_code == 303
    set_cookies = response.headers.get_list("set-cookie")
    assert any(c.startswith("gph_session=") and "Max-Age=0" in c for c in set_cookies)
    assert app.state.hub.vault.locked
    # Replaying the old cookie must not authenticate.
    client.cookies.set("gph_session", old_session_cookie or "")
    assert client.get("/entries", follow_redirects=False).status_code == 303
    client.cookies.clear()
    client.post("/sign-in", data={"password": PASSWORD}, follow_redirects=False)
    assert client.cookies.get("gph_csrf")


def test_recovery_page_ends_sessions_and_clears_cookies(tmp_path: Path) -> None:
    client, app = make_client(tmp_path)
    try:
        setup = client.post(
            "/setup",
            data={"password": PASSWORD, "confirm_recovery_key_stored": "1"},
            follow_redirects=False,
        )
        assert setup.status_code == 201
        match = re.search(r'id="recovery-key-value"[^>]*>([^<]+)<', setup.text)
        assert match
        recovery_key = match.group(1).strip()
        client.post("/sign-in", data={"password": PASSWORD}, follow_redirects=False)
        old_cookie = client.cookies.get("gph_session")
        assert old_cookie

        recovered = client.post(
            "/recover",
            data={"recovery_key": recovery_key, "new_password": PASSWORD2},
            follow_redirects=False,
        )
        assert recovered.status_code == 200
        assert app.state.hub.vault.locked
        # Old cookie must not authenticate.
        client.cookies.set("gph_session", old_cookie)
        assert client.get("/entries", follow_redirects=False).status_code == 303
        # Assertion of the mission invariant: recovery response clears session cookies.
        set_cookies = recovered.headers.get_list("set-cookie")
        assert any(
            c.startswith("gph_session=") and "Max-Age=0" in c for c in set_cookies
        ), "recovery response did not clear the session cookie"
    finally:
        client.close()


def test_html_escaping_of_all_rendered_user_fields(site: tuple[TestClient, Any, str]) -> None:
    client, app, csrf = site
    payload = '<script>alert("xss")</script><img src=x onerror=alert(1)>'
    response = client.post(
        "/entries",
        data={
            "csrf_token": csrf,
            "entry_type": "other",
            "name": f"Evil {payload}",
            "aliases": payload,
            "description": payload,
            "usage_notes": payload,
            "environment": "lab",
            "modes": "owner_only",
            "custom_label": [f"label {payload}"],
            "custom_kind": ["plain"],
            "custom_value": [f"value {payload}"],
            "custom_desc": [payload],
        },
        follow_redirects=False,
    )
    assert response.status_code == 303, response.text
    entry_id = re.search(r"/entries/([0-9a-f-]+)", response.headers["location"]).group(1)  # type: ignore[union-attr]

    for path in ["/entries", f"/entries/{entry_id}", f"/entries/{entry_id}/edit"]:
        html = client.get(path).text
        assert "<script>alert" not in html, path
        assert "<img src=x onerror" not in html, path
        escaped = "&lt;script&gt;alert" in html or "\\u003cscript" in html
        assert escaped, path


def test_import_preview_redaction_escaping_no_write_and_source_untouched(
    tmp_path: Path,
) -> None:
    client, app = make_client(tmp_path)
    try:
        csrf = setup_and_sign_in(client)
        source = tmp_path / "src_import"
        source.mkdir()
        env_file = source / "evil<img src=x onerror=alert(1)>.env"
        value = CANARY
        env_file.write_text(
            f"# <script>alert(1)</script> comment\nSERVICE=x\n"
            f"BASE_URL=https://api.example.test\nTOKEN={value}\n",
            encoding="utf-8",
        )
        original_bytes = env_file.read_bytes()
        original_mtime = env_file.stat().st_mtime_ns

        proposed = client.post(
            "/import/propose",
            data={"csrf_token": csrf, "directory": str(source)},
        )
        assert proposed.status_code == 200, proposed.text
        html = proposed.text
        assert CANARY not in html
        assert f"{value[:2]}\u2026{value[-2:]} (len {len(value)})" in html
        assert "<img src=x onerror" not in html
        assert "<script>alert(1)</script>" not in html
        assert "&lt;script&gt;alert(1)" in html or "\\u003cscript" in html
        # Nothing written before confirm.
        assert app.state.hub.vault.list_entries() == []

        match = re.search(r'action="/import/([0-9a-f-]+)/confirm"', html)
        assert match
        import_id = match.group(1)

        # Confirm without the confirm checkbox must not write.
        missing_confirm = client.post(
            f"/import/{import_id}/confirm",
            data={"csrf_token": csrf, "name_0": "Renamed", "type_0": "api_key_or_token"},
        )
        assert missing_confirm.status_code == 400
        assert app.state.hub.vault.list_entries() == []

        confirmed = client.post(
            f"/import/{import_id}/confirm",
            data={
                "csrf_token": csrf,
                "confirm": "1",
                "name_0": "Renamed Import",
                "type_0": "api_key_or_token",
            },
        )
        assert confirmed.status_code == 200, confirmed.text
        entries = app.state.hub.vault.list_entries()
        assert len(entries) == 1
        # Source material untouched in bytes and mtime.
        assert env_file.read_bytes() == original_bytes
        assert env_file.stat().st_mtime_ns == original_mtime
    finally:
        client.close()


def test_ssh_and_api_pages_wire_real_endpoints_and_render_no_secrets(
    site: tuple[TestClient, Any, str],
) -> None:
    client, app, csrf = site
    ssh = client.post(
        "/entries",
        data={
            "csrf_token": csrf,
            "entry_type": "ssh_access",
            "name": "SSH Verify",
            "field__ssh_access__host": "host.example.test",
            "field__ssh_access__username": "deploy",
            "field__ssh_access__private_key": KEY_CANARY,
            "modes": "hub",
        },
        follow_redirects=False,
    )
    assert ssh.status_code == 303
    ssh_id = re.search(r"/entries/([0-9a-f-]+)", ssh.headers["location"]).group(1)  # type: ignore[union-attr]
    # An old vault can still hold a sudo_password field on an SSH entry.
    vault = app.state.hub.vault
    old = vault.update_entry(
        ssh_id,
        expected_revision=vault.get_entry(ssh_id).revision,
        fields=[{"label": "sudo_password", "kind": "secret", "value": SUDO_CANARY}],
    )

    detail = client.get(f"/entries/{ssh_id}?change=connection")
    assert detail.status_code == 200
    assert KEY_CANARY not in detail.text
    assert "VERIFYKEYCANARY" not in detail.text
    assert SUDO_CANARY not in detail.text
    # The page has no place to type a sudo password and says why.
    assert 'name="sudo_password"' not in detail.text
    assert "The hub stores no sudo password." in detail.text
    assert "Works only with a passwordless sudo rule on the server." in detail.text
    assert "Allow sudo gives agents every admin right that rule allows." in detail.text
    assert "NOPASSWD: /usr/bin/systemctl restart myservice" in detail.text
    # The old field is one more secret of the entry: named, never shown.
    plain_page = client.get(f"/entries/{ssh_id}")
    assert "Sudo password" in plain_page.text
    assert SUDO_CANARY not in plain_page.text
    # You can remove it under Details, like a field that you added.
    details = client.get(f"/entries/{ssh_id}?change=details")
    assert 'name="remove_fields" value="sudo_password"' in details.text
    assert SUDO_CANARY not in details.text
    assert detail.text.count("ssh-settings") >= 1
    assert f"/api/v1/entries/{ssh_id}/ssh-run" in detail.text
    assert f"/api/v1/entries/{ssh_id}/ssh-settings" in detail.text

    # Every data-api-endpoint referenced by the page must be a registered route.
    route_paths: set[str] = set()

    def walk(router: Any) -> None:
        for route in router.routes:
            path = getattr(route, "path", None)
            if isinstance(path, str):
                route_paths.add(path)
            nested = getattr(route, "original_router", None)
            if nested is not None:
                walk(nested)

    walk(app.router)
    endpoints = set(re.findall(r'data-api-endpoint="([^"]+)"', detail.text))
    assert endpoints
    for endpoint in endpoints:
        normalized = re.sub(r"/api/v1/entries/[0-9a-f-]+", "/api/v1/entries/{entry_id}", endpoint)
        relative = normalized.removeprefix("/api/v1")
        assert relative in route_paths, (endpoint, route_paths)

    # Generate key works on the landed endpoint and returns only the public half.
    gen = client.post(
        f"/api/v1/entries/{ssh_id}/ssh/generate-key",
        headers={CSRF: csrf},
        json={"expected_revision": old.revision},
    )
    assert gen.status_code == 200, gen.text
    assert "ssh-ed25519" in gen.json()["public_key"]
    assert "PRIVATE KEY" not in gen.text
    assert KEY_CANARY not in gen.text

    api_id = create_api_entry_website(client, csrf, name="API Verify")
    api_detail = client.get(f"/entries/{api_id}?change=connection")
    assert api_detail.status_code == 200
    assert CANARY not in api_detail.text
    assert f"/api/v1/entries/{api_id}/api-settings" in api_detail.text
    assert f"/api/v1/entries/{api_id}/api-call" in api_detail.text


@pytest.mark.parametrize(
    ("entry_type", "setting", "endpoint"),
    [
        ("api_key_or_token", "allow_writes", "api-settings"),
        ("ssh_access", "allow_sudo", "ssh-settings"),
    ],
)
def test_operation_permission_checkbox_reflects_saved_setting(
    site: tuple[TestClient, Any, str],
    entry_type: str,
    setting: str,
    endpoint: str,
) -> None:
    client, app, csrf = site
    if entry_type == "api_key_or_token":
        entry_id = create_api_entry_website(client, csrf)
    else:
        entry_id = app.state.hub.vault.create_entry(
            name="Synthetic SSH",
            entry_type=entry_type,
            fields=[
                {"label": "host", "kind": "plain", "value": "host.example.test"},
                {"label": "username", "kind": "plain", "value": "demo"},
                {"label": "private_key", "kind": "secret", "value": KEY_CANARY},
            ],
        ).id

    def checked() -> bool:
        card = "access" if setting == "allow_writes" else "connection"
        response = client.get(f"/entries/{entry_id}?change={card}")
        assert response.status_code == 200
        checkbox = re.search(rf'<input\b[^>]*\bname="{setting}"[^>]*>', response.text)
        assert checkbox
        assert CANARY not in response.text
        assert KEY_CANARY not in response.text
        return re.search(r"\schecked(?:\s|=|>)", checkbox.group()) is not None

    assert not checked()
    for enabled in (True, True, False):
        entry = app.state.hub.vault.get_entry(entry_id)
        saved = client.patch(
            f"/api/v1/entries/{entry_id}/{endpoint}",
            headers={CSRF: csrf},
            json={"expected_revision": entry.revision, setting: enabled},
        )
        assert saved.status_code == 200, saved.text
        assert checked() is enabled
        assert checked() is enabled  # A second page load must retain the saved state.


def test_token_shown_once_and_only_hash_stored(site: tuple[TestClient, Any, str]) -> None:
    client, app, csrf = site
    created = client.post(
        "/tokens",
        data={"csrf_token": csrf, "name": "Synthetic Harness"},
        follow_redirects=False,
    )
    assert created.status_code == 201
    match = re.search(r'id="raw-agent-token"[^>]*>([^<]+)<', created.text)
    assert match
    raw_token = match.group(1).strip()
    assert raw_token
    for harness in ("Hermes", "Claude Code", "Codex", "OpenCode", "Antigravity"):
        assert harness in created.text

    later = client.get("/tokens")
    assert later.status_code == 200
    assert raw_token not in later.text
    tokens = app.state.hub.vault.list_tokens()
    assert len(tokens) == 1
    assert tokens[0].token_hash != raw_token
    assert len(tokens[0].token_hash) == 64
    # The database file on disk never contains the raw token.
    for path in app.state.config.db_path.parent.glob("**/*"):
        if path.is_file():
            assert raw_token.encode() not in path.read_bytes(), path


def test_no_external_assets_no_store_headers_and_api_not_weakened(
    site: tuple[TestClient, Any, str],
) -> None:
    client, app, csrf = site
    entry_id = create_api_entry_website(client, csrf)

    pages = [
        "/setup",
        "/sign-in",
        "/entries",
        f"/entries/{entry_id}",
        "/tokens",
        "/settings",
        "/import",
        "/activity",
    ]
    external = re.compile(r'(?:src|href)\s*=\s*["\'](https?:)?//', re.IGNORECASE)
    # The one outside link: the maker's site in the footer.
    # It loads nothing, and it does not tell that site the address of this hub.
    maker = (
        '<a class="footer-site" href="https://giljo.ai" rel="noopener noreferrer" '
        'target="_blank">giljo.ai</a>'
    )
    for path in pages:
        response = client.get(path, follow_redirects=False)
        assert response.status_code in {200, 303}, path
        if response.status_code == 200:
            assert response.text.count(maker) == 1, path
        html = response.text.replace(maker, "")
        assert not external.search(html), (path, external.search(html))
        assert "<iframe" not in html.lower()
        assert response.headers.get("cache-control") == "no-store", path
        assert response.headers.get("x-content-type-options") == "nosniff", path
        assert response.headers.get("x-frame-options") == "DENY", path

    css = client.get("/static/style.css")
    assert css.status_code == 200
    assert "http://" not in css.text and "https://" not in css.text
    assert "@import" not in css.text
    assert css.headers.get("cache-control") == "no-store"
    js = client.get("/static/app.js")
    assert js.status_code == 200
    assert "http://" not in js.text and "https://" not in js.text
    assert js.headers.get("cache-control") == "no-store"

    # Website routes do not weaken /api/v1: unauthenticated list is refused.
    anon = TestClient(app, client=("127.0.0.1", 55011))
    try:
        unauth = anon.get("/api/v1/entries")
        assert unauth.status_code == 401
        # Session cookie alone without CSRF cannot mutate /api/v1.
        no_csrf = client.post(
            f"/api/v1/entries/{entry_id}/retire", json={"expected_revision": 1}
        )
        assert no_csrf.status_code == 403
        assert no_csrf.json()["error"]["code"] == "CSRF_FAILED"
        assert app.state.hub.vault.get_entry(entry_id).state == "active"
    finally:
        anon.close()


def test_website_login_rate_limit_honored(tmp_path: Path) -> None:
    client, app = make_client(tmp_path, login_per_ip_per_minute=2)
    try:
        client.post(
            "/setup",
            data={"password": PASSWORD, "confirm_recovery_key_stored": "1"},
            follow_redirects=False,
        )
        app.state.hub.vault.lock()
        for _ in range(2):
            wrong = client.post("/sign-in", data={"password": "wrong"}, follow_redirects=False)
            assert wrong.status_code == 401
        blocked = client.post("/sign-in", data={"password": PASSWORD}, follow_redirects=False)
        assert blocked.status_code == 401
        assert "Too many tries" in blocked.text
        assert "gph_session" not in client.cookies
    finally:
        client.close()


def test_secret_check_stays_fast_on_long_repeated_header_text() -> None:
    import time

    from password_hub.website import _is_secret_looking

    header = "-----" + "BEGIN " + "{}" + "PRIVATE KEY" + "-----"
    for kind in ("", "RSA ", "EC ", "OPENSSH ", "ENCRYPTED "):
        assert _is_secret_looking("note", header.format(kind))

    hostile = "BEGIN " * 100_000
    started = time.perf_counter()
    assert not _is_secret_looking("note", hostile)
    assert time.perf_counter() - started < 2.0
