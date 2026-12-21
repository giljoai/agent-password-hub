"""Activity, Import, sign in, setup and recovery pages (synthetic data only).

Each test checks the stored state or the exact words the owner sees, not only the
status code.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from password_hub.app import create_app
from password_hub.entries import MAX_VALUE_BYTES
from password_hub.hub_state import AppConfig

PASSWORD = "correct horse battery staple"
SECRET = "SYNTH_PAGES_SECRET_1234567890"


def _client(tmp_path: Path, **overrides: Any) -> tuple[TestClient, Any]:
    kwargs: dict[str, Any] = {
        "db_path": tmp_path / "vault.db",
        "secure_cookies": False,
        "login_per_ip_per_minute": 0,
    }
    kwargs.update(overrides)
    app = create_app(config=AppConfig(**kwargs))
    return TestClient(app, client=("127.0.0.1", 55030)), app


def _setup(client: TestClient) -> None:
    setup = client.post(
        "/setup", data={"password": PASSWORD, "password_again": PASSWORD}, follow_redirects=False
    )
    assert setup.status_code == 201, setup.text


def _sign_in(client: TestClient) -> str:
    _setup(client)
    signed = client.post("/sign-in", data={"password": PASSWORD}, follow_redirects=False)
    assert signed.status_code == 303
    csrf = client.cookies.get("gph_csrf")
    assert csrf
    return csrf


def _import_folder(client: TestClient, csrf: str, folder: Path) -> tuple[str, str]:
    preview = client.post(
        "/import/propose", data={"csrf_token": csrf, "directory": str(folder)}
    )
    assert preview.status_code == 200, preview.text
    found = re.search(r'action="/import/([0-9a-f-]+)/confirm"', preview.text)
    assert found
    return found.group(1), preview.text


def test_setup_refuses_two_different_passwords_and_writes_nothing(tmp_path: Path) -> None:
    client, app = _client(tmp_path)
    with client:
        bad = client.post(
            "/setup",
            data={"password": PASSWORD, "password_again": PASSWORD + "x"},
            follow_redirects=False,
        )
        assert bad.status_code == 400
        assert "not the same" in bad.text
        assert app.state.hub.vault.first_run
        _setup(client)
        assert not app.state.hub.vault.first_run


def test_recovery_key_page_asks_for_the_stored_tick_before_sign_in(tmp_path: Path) -> None:
    client, _app = _client(tmp_path)
    with client:
        page = client.post(
            "/setup", data={"password": PASSWORD, "password_again": PASSWORD}
        ).text
        form = re.search(r'<form method="get" action="/sign-in".*?</form>', page, re.S)
        assert form, "no finish form"
        tick = r'<input type="checkbox" id="recovery-key-stored" required>'
        assert re.search(tick, form.group(0))
        assert "Finish and sign in" in form.group(0)


def test_recovery_refuses_two_different_new_passwords(tmp_path: Path) -> None:
    client, app = _client(tmp_path)
    with client:
        page = client.post(
            "/setup", data={"password": PASSWORD, "password_again": PASSWORD}
        ).text
        key = re.search(r'id="recovery-key-value"[^>]*>([^<]+)<', page)
        assert key
        bad = client.post(
            "/recover",
            data={
                "recovery_key": key.group(1).strip(),
                "new_password": "another long password",
                "new_password_again": "another long passwordX",
            },
        )
        assert bad.status_code == 400 and "not the same" in bad.text
        # The old password still works: nothing was changed.
        app.state.hub.vault.lock()
        ok = client.post("/sign-in", data={"password": PASSWORD}, follow_redirects=False)
        assert ok.status_code == 303


def test_wrong_password_says_how_many_tries_are_left(tmp_path: Path) -> None:
    client, app = _client(tmp_path, login_per_ip_per_minute=5)
    with client:
        _setup(client)
        app.state.hub.vault.lock()
        first = client.post("/sign-in", data={"password": "wrong"})
        assert "That password is not right. 4 tries left this minute." in first.text
        client.post("/sign-in", data={"password": "wrong"})
        client.post("/sign-in", data={"password": "wrong"})
        last = client.post("/sign-in", data={"password": "wrong"})
        assert "1 try left this minute." in last.text
        final = client.post("/sign-in", data={"password": "wrong"})
        assert "No tries left. Wait one minute." in final.text
        blocked = client.post("/sign-in", data={"password": PASSWORD})
        assert "Too many tries" in blocked.text


def test_import_starts_every_entry_with_no_tools(tmp_path: Path) -> None:
    client, app = _client(tmp_path)
    with client:
        csrf = _sign_in(client)
        folder = tmp_path / "import"
        folder.mkdir()
        (folder / "mail.env").write_text(f"MAIL_API_KEY={SECRET}\n", encoding="utf-8")
        (folder / "old.env.bak").write_text(f"OLD_API_KEY={SECRET}\n", encoding="utf-8")
        import_id, _ = _import_folder(client, csrf, folder)
        done = client.post(
            f"/import/{import_id}/confirm", data={"csrf_token": csrf, "confirm": "1"}
        )
        assert done.status_code == 200, done.text
        assert "No tool can use the new entries yet" in done.text
        entries = app.state.hub.vault.list_entries(include_retired=True)
        assert entries
        for entry in entries:
            assert entry.allowed_token_ids == [], (entry.name, entry.allowed_token_ids)
        assert SECRET not in done.text


def test_import_says_which_file_it_skipped_and_why(tmp_path: Path) -> None:
    client, _app = _client(tmp_path)
    with client:
        csrf = _sign_in(client)
        folder = tmp_path / "import"
        folder.mkdir()
        (folder / "small.env").write_text(f"SMALL_API_KEY={SECRET}\n", encoding="utf-8")
        (folder / "big-dump.json").write_bytes(b"{" + b" " * (MAX_VALUE_BYTES + 10) + b"}")
        (folder / "link.env").symlink_to(folder / "small.env")
        import_id, preview = _import_folder(client, csrf, folder)
        assert "big-dump.json was skipped: it is bigger than 1 MB." in preview
        assert "link.env was skipped: it is a link, not a file." in preview
        done = client.post(
            f"/import/{import_id}/confirm", data={"csrf_token": csrf, "confirm": "1"}
        )
        assert "Files not read (2)" in done.text
        assert "big-dump.json" in done.text and "link.env" in done.text


def test_activity_uses_plain_words_stoplight_and_pages(tmp_path: Path) -> None:
    client, app = _client(tmp_path)
    with client:
        _sign_in(client)
        vault = app.state.hub.vault
        for index in range(30):
            vault.create_token(f"tool-{index}", entry_scope="all_active")
        page = client.get("/activity").text
        assert "Connected a tool" in page
        assert "1 to 25 of " in page and 'rel="next"' in page
        assert "token_created" in page  # the exact record stays, in small print
        second = client.get("/activity?page=2").text
        assert "26 to " in second and 'rel="prev"' in second
        only = client.get("/activity?q=tool-7").text
        assert "1 to 1 of 1" in only
        problems = client.get("/activity?problems=1").text
        assert "tone-green" not in problems
        assert "Nothing matches" in problems


def test_setup_refuses_a_form_sent_from_another_site(tmp_path: Path) -> None:
    client, app = _client(tmp_path)
    with client:
        data = {"password": PASSWORD, "password_again": PASSWORD}
        for headers in (
            {"origin": "https://evil.example.test"},
            {"sec-fetch-site": "cross-site"},
            {"sec-fetch-site": "same-site"},
            {"sec-fetch-site": "cross-site", "origin": "null"},
        ):
            refused = client.post("/setup", data=data, headers=headers, follow_redirects=False)
            assert refused.status_code == 403, headers
            assert app.state.hub.vault.first_run, headers
        same = client.post(
            "/setup",
            data=data,
            # What a real browser sends from the hub's own page (no-referrer policy).
            headers={"origin": "null", "sec-fetch-site": "same-origin"},
            follow_redirects=False,
        )
        assert same.status_code == 201, same.text


def test_import_result_lists_only_the_servers_own_skipped_files(tmp_path: Path) -> None:
    client, _app = _client(tmp_path)
    with client:
        csrf = _sign_in(client)
        folder = tmp_path / "import"
        folder.mkdir()
        (folder / "small.env").write_text(f"SMALL_API_KEY={SECRET}\n", encoding="utf-8")
        import_id, preview = _import_folder(client, csrf, folder)
        assert 'name="skipped_file"' not in preview
        done = client.post(
            f"/import/{import_id}/confirm",
            data={"csrf_token": csrf, "confirm": "1", "skipped_file": "forged.env: made up"},
        )
        assert done.status_code == 200
        assert "forged.env" not in done.text and "Files not read" not in done.text


def test_times_carry_utc_for_the_browser_to_show_in_the_owner_zone() -> None:
    from password_hub.website import _env

    friendly = str(_env.filters["friendly"]("2026-12-21T01:50:00+00:00"))
    full = str(_env.filters["localtime"]("2026-12-21T01:50:00"))
    assert 'datetime="2026-12-21T01:50:00+00:00" data-fmt="friendly"' in friendly
    assert 'datetime="2026-12-21T01:50:00+00:00" data-fmt="full"' in full
    assert _env.filters["friendly"](None) == "—"
    script = (Path(__file__).resolve().parents[1] / "src/password_hub/static/app.js").read_text()
    assert 'querySelectorAll("time[data-fmt]")' in script
